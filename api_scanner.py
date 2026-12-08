#!/usr/bin/env python3
"""API Security Tester — defensive scanner for the user's OWN API.

Only test an API you own or have written permission to test.
Every check is a safe, read-only GET request: no data is modified,
no payload is injected, nothing is exploited. The scanner only
observes how the API responds to normal requests.

Checks (5, weights sum to 100):
    auth, rate_limit, sensitive_data, headers, verbose_errors
"""
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import requests

CHECK_DEFS = [
    {
        "id": "auth", "title": "Missing authentication",
        "severity": "HIGH", "weight": 25,
        "fix": "Require a valid token on every protected endpoint and "
               "return 401 (no token) or 403 (bad token) otherwise.",
    },
    {
        "id": "rate_limit", "title": "No rate limiting",
        "severity": "MEDIUM", "weight": 20,
        "fix": "Add a rate limit (e.g. 100 requests/minute per client) and "
               "return HTTP 429 with a Retry-After header when it is hit.",
    },
    {
        "id": "sensitive_data", "title": "Sensitive data in responses",
        "severity": "HIGH", "weight": 20,
        "fix": "Never return passwords, tokens, secrets or card numbers in "
               "API responses. Filter sensitive fields before serialising.",
    },
    {
        "id": "headers", "title": "Missing security headers",
        "severity": "MEDIUM", "weight": 15,
        "fix": "Add Strict-Transport-Security, X-Content-Type-Options, "
               "X-Frame-Options, Referrer-Policy and Content-Security-Policy.",
    },
    {
        "id": "verbose_errors", "title": "Overly verbose error messages",
        "severity": "MEDIUM", "weight": 20,
        "fix": "Return a generic error message and an error code only. "
               "Log the details server-side, never in the response.",
    },
]

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Content-Security-Policy",
]

# Keys that must never appear in a response body.
SENSITIVE_KEYS = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|"
    r"private[_-]?key|credit[_-]?card|card[_-]?number|"
    r"ssn|social[_-]?security)", re.IGNORECASE)

# Patterns that look like real secrets / card numbers in a value.
SENSITIVE_VALUE_PATTERNS = [
    (re.compile(r"\b(?:\d[ -]?){13,16}\d\b"), "possible credit-card number"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "possible JWT token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "private key block"),
    (re.compile(r"(?i)(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})"),
     "possible API key / credential"),
]

VERBOSE_ERROR_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
     "Python traceback"),
    (re.compile(r"Stack trace|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_.$]+:\d+\)"),
     "stack trace"),
    (re.compile(r"(?i)sql syntax|ORA-\d+|pg_query|MySQL server|SQLite3?::"),
     "database error details"),
    (re.compile(r"(?i)File \"[^\"]+\.(py|js|php|java)\", line \d+"),
     "source file path and line number"),
    (re.compile(r"(?i)(NullPointerException|unhandled exception|"
                r"Internal Server Error.*Exception)"), "unhandled exception"),
]


@dataclass
class CheckResult:
    id: str
    title: str
    severity: str
    weight: int
    passed: bool
    evidence: str
    fix: str
    applicable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    score: int
    checks: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "target": self.target,
            "score": self.score,
            "created_at": self.created_at,
            "checks": [c.to_dict() for c in self.checks],
        }

    @property
    def failed(self):
        return [c for c in self.checks if c.applicable and not c.passed]

    @property
    def passed_count(self):
        return sum(1 for c in self.checks if c.applicable and c.passed)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(check_id):
    return next(d for d in CHECK_DEFS if d["id"] == check_id)


def _make(check_id, passed, evidence, applicable=True):
    d = _def(check_id)
    return CheckResult(
        id=d["id"], title=d["title"], severity=d["severity"],
        weight=d["weight"], passed=passed, evidence=evidence,
        fix=d["fix"], applicable=applicable,
    )


def _score(checks):
    applicable = [c for c in checks if c.applicable]
    total = sum(c.weight for c in applicable)
    if total == 0:
        return 100
    deducted = sum(c.weight for c in applicable if not c.passed)
    return max(0, round(100 * (1 - deducted / total)))


def _find_sensitive(obj, path="$", found=None):
    """Recursively look for sensitive keys / values in decoded JSON."""
    if found is None:
        found = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if SENSITIVE_KEYS.search(str(key)):
                found.append(f"sensitive key '{key}' at {path}")
            _find_sensitive(value, f"{path}.{key}", found)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _find_sensitive(item, f"{path}[{i}]", found)
    elif isinstance(obj, str):
        for pattern, label in SENSITIVE_VALUE_PATTERNS:
            if pattern.search(obj):
                found.append(f"{label} in value at {path}")
    return found


def find_sensitive_data(text):
    """Scan a response body (JSON or plain text) for sensitive data."""
    found = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        data = None
    if data is not None:
        found.extend(_find_sensitive(data))
    else:
        for pattern, label in SENSITIVE_VALUE_PATTERNS:
            if pattern.search(text):
                found.append(label)
    return found


def check_verbose_errors(text):
    """Return a list of verbose-error clues found in a response body."""
    clues = []
    for pattern, label in VERBOSE_ERROR_PATTERNS:
        if pattern.search(text or ""):
            clues.append(label)
    return clues


def scan_api(base_url, endpoints=None, token=None, timeout=10,
             rate_burst=10):
    """Scan an API the user owns (or has permission to test).

    Only safe GET requests are sent. ``endpoints`` are paths probed
    without a token (default: ["/", "/api/users", "/api/data"]).
    ``token`` is an optional bearer token used only to compare the
    authenticated response with the unauthenticated one.
    """
    base_url = base_url.rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        base_url = "https://" + base_url
    endpoints = endpoints or ["/", "/api/users", "/api/data"]

    session = requests.Session()
    session.headers.update(
        {"User-Agent": "API-Security-Tester/1.0 (defensive scan)"})
    checks = []

    def _get(path, with_token=False):
        headers = {}
        if with_token and token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            return session.get(base_url + path, headers=headers,
                               timeout=timeout, allow_redirects=True)
        except requests.RequestException:
            return None

    # --- 1. Missing authentication -------------------------------------
    # A protected endpoint must refuse a request sent without any token.
    auth_results = []
    for path in endpoints:
        resp = _get(path)
        if resp is None:
            auth_results.append(f"{path}: no response")
        elif resp.status_code in (401, 403):
            auth_results.append(f"{path}: {resp.status_code} (protected)")
        elif resp.status_code == 404:
            auth_results.append(f"{path}: 404 (not an endpoint)")
        else:
            auth_results.append(
                f"{path}: HTTP {resp.status_code} WITHOUT a token")
    unprotected = [r for r in auth_results if "WITHOUT a token" in r]
    reachable = [r for r in auth_results if "404" not in r and "no response" not in r]
    if not reachable:
        checks.append(_make("auth", True,
                            "No probed endpoint responded, so nothing to "
                            "judge — check the base URL and endpoints.",
                            applicable=False))
    else:
        checks.append(_make("auth", not unprotected,
                            "All probed endpoints require authentication."
                            if not unprotected
                            else "Endpoints reachable without a token: "
                                 + "; ".join(unprotected)))

    # --- 2. Rate limiting ----------------------------------------------
    # Send a small burst of safe GETs at the first reachable endpoint.
    burst_path = next((p for p in endpoints
                       if _get(p) is not None), endpoints[0])
    limited = False
    retry_after = False
    statuses = []
    for _ in range(rate_burst):
        resp = _get(burst_path)
        if resp is None:
            break
        statuses.append(resp.status_code)
        if resp.status_code == 429:
            limited = True
            retry_after = "Retry-After" in resp.headers
            break
    checks.append(_make("rate_limit", limited,
                        f"Rate limiting detected: HTTP 429 returned"
                        + (" with Retry-After." if retry_after else ".")
                        if limited
                        else f"No 429 after {len(statuses)} rapid GETs to "
                             f"{burst_path} — the API may have no rate limit."))

    # --- 3. Sensitive data in responses --------------------------------
    leaks = []
    for path in endpoints:
        resp = _get(path)
        if resp is None or not resp.text:
            continue
        for hit in find_sensitive_data(resp.text):
            leaks.append(f"{path}: {hit}")
    checks.append(_make("sensitive_data", not leaks,
                        "No sensitive keys or values found in responses."
                        if not leaks
                        else "Sensitive data leaked: " + "; ".join(leaks[:6])
                             + (f" (+{len(leaks) - 6} more)"
                                if len(leaks) > 6 else "")))

    # --- 4. Security headers -------------------------------------------
    home = _get(endpoints[0])
    headers = home.headers if home is not None else {}
    missing = [h for h in REQUIRED_HEADERS if h not in headers]
    checks.append(_make("headers", not missing,
                        "All 5 security headers present." if not missing
                        else f"Missing headers: {', '.join(missing)}"))

    # --- 5. Verbose error messages -------------------------------------
    clues = []
    for path in ["/api/does-not-exist-xyz", "/api/users/abc%"]:
        resp = _get(path)
        if resp is None:
            continue
        for clue in check_verbose_errors(resp.text):
            clues.append(f"{path}: {clue}")
    checks.append(_make("verbose_errors", not clues,
                        "Error responses are generic, no internals leaked."
                        if not clues
                        else "Verbose errors leak internals: "
                             + "; ".join(sorted(set(clues)))))

    order = [d["id"] for d in CHECK_DEFS]
    checks.sort(key=lambda c: order.index(c.id))
    return ScanResult(target=base_url, score=_score(checks),
                      checks=checks, created_at=_now())
