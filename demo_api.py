#!/usr/bin/env python3
"""Demo API with INTENTIONAL (safe, fake) flaws — for testing only.

Run it, then point the API Security Tester at http://127.0.0.1:3132
and watch it find the flaws. All data is fake. No real users, no real
secrets, no database. Never expose this demo to the internet.

Flaws (on purpose):
  * /api/users returns fake user records INCLUDING a password field.
  * No authentication on any endpoint.
  * No rate limiting.
  * No security headers.
  * /api/does-not-exist returns a verbose fake traceback.
"""
from flask import Flask, jsonify

app = Flask(__name__)

FAKE_USERS = [
    {"id": 1, "name": "Demo Alice", "email": "alice@example.test",
     "password": "hunter2", "api_key": "sk-demo-1234567890abcdef"},
    {"id": 2, "name": "Demo Bob", "email": "bob@example.test",
     "password": "letmein123", "credit_card": "4111 1111 1111 1111"},
]


@app.route("/")
def home():
    return jsonify({"service": "demo-api", "version": "1.0"})


@app.route("/api/users")
def users():
    # FLAW (intentional): passwords and secrets in the response.
    return jsonify(FAKE_USERS)


@app.route("/api/data")
def data():
    return jsonify({"items": ["alpha", "beta"], "count": 2})


@app.route("/api/does-not-exist-xyz")
def verbose_error():
    # FLAW (intentional): verbose fake error with internals.
    return (
        'Traceback (most recent call last):\n'
        '  File "/home/demo/app.py", line 42, in users\n'
        '    raise ValueError("demo database error: SQL syntax near '
        'SELECT * FROM users")\n'
        'ValueError: demo database error\n',
        500,
    )


@app.errorhandler(404)
def not_found(error):  # noqa: ARG001
    return (
        'Traceback (most recent call last):\n'
        '  File "/home/demo/app.py", line 99, in dispatch\n'
        'ValueError: no route for this path\n',
        404,
    )


if __name__ == "__main__":
    print("Demo API (intentionally flawed, fake data only) — "
          "http://127.0.0.1:3132")
    app.run(host="127.0.0.1", port=3132, debug=False)
