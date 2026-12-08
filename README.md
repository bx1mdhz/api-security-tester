# API Security Tester v1

**Test the security of your OWN API — safely, with read-only requests.**

A defensive Python tool that probes an API you own (or have written
permission to test) and scores it 0–100, with a fix list for every
failed check.

> ⚠️ **Legal warning — read this first.**
> Only test an API **you own** or have **written permission** to test.
> This tool sends safe, read-only GET requests only. It never modifies
> data, never injects payloads (no SQL injection, no XSS, no fuzzing),
> and contains no exploit code. If an API is not yours, do not scan it.

## What it checks (5 checks, 0–100 score)

| Check | Weight | What it does |
|---|---|---|
| Missing authentication | 25 | Requests each endpoint with NO token — a protected endpoint must answer 401/403 |
| No rate limiting | 20 | Sends a small burst of safe GETs and looks for HTTP 429 |
| Sensitive data in responses | 20 | Scans JSON for keys like `password`, `token`, `secret`, `api_key`, card numbers, JWTs, private keys |
| Missing security headers | 15 | Checks for HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, CSP |
| Overly verbose error messages | 20 | Requests a bad path and looks for tracebacks, stack traces, DB errors, file paths |

## Run it

```bash
cd api-security-tester
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Enter your API base URL (for example `https://api.example.com`).
2. Optionally list endpoints to probe, e.g. `/api/users, /api/data`.
3. Click **Test API** — read the score, the evidence, and the fix list.

## CLI

```bash
python api_tester.py scan http://127.0.0.1:3132
python api_tester.py scan https://api.example.com --endpoint /api/users --endpoint /api/orders
python api_tester.py scan https://api.example.com --token YOUR_TOKEN --output report.md
```

## Try it with the demo API (no real API needed)

The repo includes a tiny Flask demo API with intentional, safe flaws
(fake data only, nothing real). Run it in a second terminal:

```bash
python api_tester.py demo        # demo API on http://127.0.0.1:3132
python api_tester.py scan http://127.0.0.1:3132
```

Expect a low score: the demo leaks fake passwords, has no auth, no
rate limit, no security headers, and verbose fake tracebacks.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, reports) — port 3131 |
| `api_tester.py` | Command-line interface |
| `api_scanner.py` | 5 read-only checks, 0–100 score |
| `demo_api.py` | Tiny demo API with intentional safe flaws (port 3132) |
| `db.py` | SQLite test history (`api_scans.db`) |
| `templates/`, `static/` | Web UI |
| `tests/test_api_tester.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
