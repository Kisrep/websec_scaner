from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, Response, render_template, request

from scanner.engine import run_scan
from scanner.models import Severity
from scanner.verify import verify_ownership

app = Flask(__name__)
DB_PATH = Path("scans.db")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                target TEXT NOT NULL,
                pages_scanned INTEGER NOT NULL,
                duration REAL NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                findings_json TEXT NOT NULL
            )
            """
        )


def calculate_score(findings) -> tuple[int, str]:
    penalties = {4: 25, 3: 15, 2: 7, 1: 3, 0: 0}
    score = 100
    for f in findings:
        sev_val = f.severity.value if hasattr(f.severity, "value") else int(f.severity)
        score -= penalties.get(sev_val, 0)
    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def save_scan(result) -> int:
    score, grade = calculate_score(result.findings)
    serialized = []
    for f in result.findings:
        item = asdict(f)
        item["severity"] = f.severity.value
        serialized.append(item)

    now = datetime.now().strftime("%d.%m.%Y %H:%M")
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (created_at, target, pages_scanned, duration, score, grade, findings_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, result.target, result.pages_scanned, result.duration, score, grade, json.dumps(serialized, ensure_ascii=False)),
        )
        return cur.lastrowid


def load_scan(scan_id: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

    if not row:
        return None

    findings = [
        SimpleNamespace(
            check_id=item["check_id"],
            title=item["title"],
            severity=Severity(item["severity"]),
            url=item["url"],
            evidence=item["evidence"],
            recommendation=item["recommendation"],
            occurrences=item.get("occurrences", 1),
        )
        for item in json.loads(row["findings_json"])
    ]

    return SimpleNamespace(
        id=row["id"],
        created_at=row["created_at"],
        target=row["target"],
        pages_scanned=row["pages_scanned"],
        duration=row["duration"],
        score=row["score"],
        grade=row["grade"],
        findings=findings,
    )


def get_history(limit: int = 8) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, created_at, target, score, grade, findings_json FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "created_at": r["created_at"],
            "target": r["target"],
            "score": r["score"],
            "grade": r["grade"],
            "count": len(json.loads(r["findings_json"])),
        }
        for r in rows
    ]


init_db()


@app.route("/", methods=["GET", "POST"])
def index():
    url = ""
    token = ""
    error = None
    result = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        token = request.form.get("token", "").strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        if not verify_ownership(url, token or None):
            error = "Не удалось подтвердить владение сайтом. Для внешних адресов нужен файл /.well-known/websec-verify.txt с токеном."
        else:
            raw_result = run_scan(url, max_pages=15)
            scan_id = save_scan(raw_result)
            result = load_scan(scan_id)
    else:
        scan_id_arg = request.args.get("scan_id", type=int)
        if scan_id_arg:
            result = load_scan(scan_id_arg)

    return render_template(
        "index.html",
        url=url,
        token=token,
        error=error,
        result=result,
        history=get_history(),
        is_report=False,
    )


@app.route("/download-report/<int:scan_id>")
def download_report(scan_id: int):
    result = load_scan(scan_id)
    if result is None:
        return "Отчёт не найден.", 404

    rendered = render_template(
        "index.html",
        url="",
        token="",
        error=None,
        result=result,
        history=[],
        is_report=True,
    )
    return Response(
        rendered,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename=websec_report_{scan_id}.html"},
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
