#!/usr/bin/env python3
"""API Security Tester v1 — Flask web UI.

Defensive / legal only. Only test an API you own or have written
permission to test. The scanner sends safe read-only GET requests
and never modifies data.
"""
from flask import Flask, render_template, request

import db as dbmod
from api_scanner import scan_api

app = Flask(__name__)
app.secret_key = "api-tester-local-only-change-me"


def _render_report_markdown(scan):
    lines = ["# API Security Test Report", "",
             f"- **Target:** {scan['target']}",
             f"- **Score:** {scan['score']}/100",
             f"- **Date:** {scan['created_at']}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in scan["checks"]:
        status = "n/a" if not c["applicable"] else ("PASS" if c["passed"] else "FAIL")
        lines.append(f"| {c['title']} | {status} | {c['evidence']} | {c['fix']} |")
    return "\n".join(lines)


@app.route("/", methods=["GET"])
def index():
    scans = dbmod.list_scans()
    return render_template("index.html", scans=scans, result=None,
                           target="", message=None)


@app.route("/scan", methods=["POST"])
def do_scan():
    target = request.form.get("target", "").strip()
    token = request.form.get("token", "").strip() or None
    endpoints_raw = request.form.get("endpoints", "").strip()
    endpoints = [e.strip() for e in endpoints_raw.split(",") if e.strip()] or None
    message = None
    result = None
    if not target:
        message = "Please enter your API base URL."
    else:
        try:
            scan = scan_api(target, endpoints=endpoints, token=token)
            scan_id = dbmod.save_scan(scan)
            result = {"id": scan_id, **scan.to_dict()}
        except Exception as exc:  # noqa: BLE001 - show the error in the UI
            message = f"Scan failed: {exc}"
    scans = dbmod.list_scans()
    return render_template("index.html", scans=scans, result=result,
                           target=target, message=message)


@app.route("/report/<int:scan_id>", methods=["GET"])
def report(scan_id):
    scan = dbmod.get_scan(scan_id)
    if not scan:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        return _render_report_markdown(scan), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition":
                f"attachment; filename=api-report-{scan_id}.md",
        }
    return render_template("report.html", scan=scan)


if __name__ == "__main__":
    print("API Security Tester v1 — http://127.0.0.1:3131")
    print("Defensive use only: only test APIs you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
