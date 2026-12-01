
import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "scanner.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            scan_status TEXT NOT NULL,
            website_title TEXT,
            http_status INTEGER,
            response_time REAL,
            total_findings INTEGER NOT NULL,
            result_json TEXT NOT NULL
        )""")


def create_scan(result):
    with connect() as conn:
        cur = conn.execute("""INSERT INTO scans
        (target_url, scan_date, scan_status, website_title, http_status, response_time, total_findings, result_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            result["target_url"],
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Completed",
            result.get("website_title"),
            result.get("http_status"),
            result.get("response_time"),
            len(result.get("findings", [])),
            json.dumps(result)
        ))
        return cur.lastrowid


def decode(row):
    if row is None:
        return None

    data = dict(row)
    data["result"] = json.loads(data.pop("result_json"))
    data["findings"] = data["result"].get("findings", [])
    return data


def get_scan(scan_id):
    with connect() as conn:
        return decode(
            conn.execute(
                "SELECT * FROM scans WHERE id=?",
                (scan_id,)
            ).fetchone()
        )


def get_history(limit=None):
    sql, params = "SELECT * FROM scans ORDER BY id DESC", ()

    if limit is not None:
        sql, params = sql + " LIMIT ?", (limit,)

    with connect() as conn:
        return [
            decode(row)
            for row in conn.execute(sql, params).fetchall()
        ]


def delete_scan(scan_id):
    with connect() as conn:
        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))


def dashboard_stats():
    counts = {
        "total": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    with connect() as conn:
        rows = conn.execute("SELECT result_json FROM scans").fetchall()

    counts["total"] = len(rows)

    for row in rows:
        for item in json.loads(row["result_json"]).get("findings", []):
            level = item.get("risk", "Informational").lower()

            if level in ("high", "medium", "low"):
                counts[level] += 1
            else:
                counts["info"] += 1

    return counts
