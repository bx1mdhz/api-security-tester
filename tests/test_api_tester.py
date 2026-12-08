"""Tests for the API Security Tester v1.

The intentionally flawed demo API runs on a local ephemeral port —
no real API or internet is touched.
"""
import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).parent.parent))

from api_scanner import (  # noqa: E402
    check_verbose_errors,
    find_sensitive_data,
    scan_api,
)
from demo_api import app as demo_app  # noqa: E402


@pytest.fixture(scope="module")
def demo_url():
    """Run the demo API on 127.0.0.1 with an OS-chosen free port."""
    server = make_server("127.0.0.1", 0, demo_app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _check(scan, check_id):
    return next(c for c in scan.checks if c.id == check_id)


def test_demo_api_scores_low(demo_url):
    scan = scan_api(demo_url)
    assert scan.score < 40, f"flawed demo should score low, got {scan.score}"
    assert len(scan.checks) == 5
    for cid in ["auth", "rate_limit", "sensitive_data", "headers",
                "verbose_errors"]:
        assert not _check(scan, cid).passed, f"{cid} should fail on demo"


def test_auth_check_finds_open_endpoints(demo_url):
    scan = scan_api(demo_url)
    evidence = _check(scan, "auth").evidence
    assert "/api/users" in evidence
    assert "WITHOUT a token" in evidence


def test_sensitive_data_finds_password_and_card(demo_url):
    scan = scan_api(demo_url)
    evidence = _check(scan, "sensitive_data").evidence
    assert "password" in evidence.lower()
    assert "credit-card" in evidence.lower() or "card" in evidence.lower()


def test_verbose_errors_detected(demo_url):
    scan = scan_api(demo_url)
    assert "Traceback" in _check(scan, "verbose_errors").evidence \
        or "traceback" in _check(scan, "verbose_errors").evidence.lower()


def test_find_sensitive_data_on_clean_json():
    assert find_sensitive_data('{"name": "Alice", "age": 30}') == []


def test_find_sensitive_data_on_leaky_json():
    hits = find_sensitive_data(
        '{"user": "bob", "password": "secret123", "token": "abc"}')
    assert any("password" in h for h in hits)
    assert any("token" in h for h in hits)


def test_find_sensitive_data_detects_card_number():
    hits = find_sensitive_data('{"note": "card 4111 1111 1111 1111"}')
    assert any("credit-card" in h for h in hits)


def test_find_sensitive_data_detects_jwt():
    hits = find_sensitive_data(
        '{"auth": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"}')
    assert any("JWT" in h for h in hits)


def test_verbose_error_detection():
    clues = check_verbose_errors(
        "Traceback (most recent call last):\n  File \"/app/main.py\", line 3")
    assert clues
    assert check_verbose_errors("Something went wrong. Try again later.") == []


def test_score_is_100_minus_weights(demo_url):
    scan = scan_api(demo_url)
    assert scan.score == 100 - sum(c.weight for c in scan.failed)


def test_scan_unreachable_host_does_not_crash():
    # Nothing listens here; every check must degrade gracefully.
    scan = scan_api("http://127.0.0.1:1")
    assert isinstance(scan.score, int)
    assert 0 <= scan.score <= 100
    assert len(scan.checks) == 5


def test_custom_endpoints_respected(demo_url):
    scan = scan_api(demo_url, endpoints=["/api/data"])
    assert scan.target == demo_url
    assert len(scan.checks) == 5
