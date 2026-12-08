#!/usr/bin/env python3
"""Tiny SQLite store for API scan history (optional — the tool works without it)."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "api_scans.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               target TEXT, score INTEGER,
               created_at TEXT, checks_json TEXT)"""
    )
    conn.commit()
    return conn


def save_scan(scan, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO scans (target, score, created_at, checks_json)"
        " VALUES (?, ?, ?, ?)",
        (scan.target, scan.score, scan.created_at,
         json.dumps([c.to_dict() for c in scan.checks])),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def list_scans(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, target, score, created_at FROM scans"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "target": r[1], "score": r[2],
             "created_at": r[3]} for r in rows]


def get_scan(scan_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, target, score, created_at, checks_json"
        " FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "target": row[1], "score": row[2],
            "created_at": row[3], "checks": json.loads(row[4])}
