#!/usr/bin/env python3
"""API Security Tester — command-line interface.

Defensive only: only test an API you own or have written permission
to test. Only safe GET requests are sent; nothing is modified.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from api_scanner import CHECK_DEFS, scan_api  # noqa: E402


def _render_markdown(scan):
    lines = ["# API Security Test Report", "",
             f"- **Target:** {scan.target}",
             f"- **Score:** {scan.score}/100",
             f"- **Date:** {scan.created_at}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in scan.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        lines.append(f"| {c.title} | {status} | {c.evidence} | {c.fix} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Test the security of YOUR OWN API (read-only GETs only).")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan an API base URL")
    p_scan.add_argument("url", help="Base URL, e.g. http://127.0.0.1:3132")
    p_scan.add_argument("--endpoint", action="append", default=[],
                        help="Extra endpoint path to probe (repeatable)")
    p_scan.add_argument("--token", default=None,
                        help="Optional bearer token (for comparison only)")
    p_scan.add_argument("--output", default=None,
                        help="Write a Markdown report to this file")

    sub.add_parser("demo", help="Start the intentionally flawed demo API "
                                "(fake data, port 3132)")

    args = parser.parse_args(argv)

    if args.command == "demo":
        from demo_api import app
        print("Demo API (intentionally flawed, fake data only) — "
              "http://127.0.0.1:3132")
        app.run(host="127.0.0.1", port=3132, debug=False)
        return 0

    endpoints = args.endpoint or None
    scan = scan_api(args.url, endpoints=endpoints, token=args.token)
    print(f"Target: {scan.target}")
    print(f"Score:  {scan.score}/100")
    print()
    for c in scan.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        print(f"[{status}] {c.title} ({c.severity}, -{c.weight})")
        print(f"        {c.evidence}")
        if not c.passed and c.applicable:
            print(f"        Fix: {c.fix}")
    if args.output:
        Path(args.output).write_text(_render_markdown(scan), encoding="utf-8")
        print(f"\nReport written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
