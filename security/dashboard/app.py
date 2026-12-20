
from pathlib import Path
import os
import csv
import io
import json
import sqlite3
import subprocess
import sys
import threading

from flask import Flask, jsonify, render_template, request, Response

from security.collector.database import SecurityDatabase


# ============================================================
# CONFIGURATION
# ============================================================


app = Flask(__name__)


@app.after_request
def add_security_headers(response):
    """Apply security headers to every dashboard response."""
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response


DB_PATH = Path(os.environ.get(
    "VANTA_DB_PATH",
    str(Path(__file__).resolve().parents[1] / "collector" / "security.db")
)).expanduser().resolve()

PROJECT_ROOT = Path(__file__).resolve().parents[2]

STATUSES = {
    "OPEN",
    "IN PROGRESS",
    "FIXED",
    "FALSE POSITIVE",
}

SORT = """
CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH' THEN 2
    WHEN 'MEDIUM' THEN 3
    WHEN 'LOW' THEN 4
    WHEN 'INFO' THEN 5
    ELSE 6
END, id DESC
"""

# Empêche plusieurs synchronisations simultanées
sync_lock = threading.Lock()


# ============================================================
# DATABASE
# ============================================================

def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def ensure_schema():
    # Initialise toutes les tables principales du collecteur.
    SecurityDatabase(DB_PATH)

    with get_db() as con:

        con.execute("""
            CREATE TABLE IF NOT EXISTS finding_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                comment TEXT DEFAULT '',
                changed_at TEXT NOT NULL DEFAULT (
                    strftime('%Y-%m-%dT%H:%M:%fZ','now')
                )
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanner TEXT NOT NULL,
                report_name TEXT DEFAULT '',
                findings_count INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL DEFAULT (
                    strftime('%Y-%m-%dT%H:%M:%fZ','now')
                ),
                duration_seconds REAL,
                status TEXT NOT NULL DEFAULT 'COMPLETED'
            )
        """)

        con.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_finding_events_finding
            ON finding_events(finding_id)
        """)

        con.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scan_runs_started
            ON scan_runs(started_at)
        """)


ensure_schema()


# ============================================================
# FINDINGS FILTERS
# ============================================================

def filtered_findings(args):

    clauses = []
    params = []

    search = args.get("search", "").strip()
    severity = args.get("severity", "").strip().upper()
    scanner = args.get("scanner", "").strip().lower()
    status = args.get("status", "").strip().upper()

    if search:
        clauses.append("""
            (
                title LIKE ?
                OR finding_id LIKE ?
                OR package LIKE ?
                OR location LIKE ?
            )
        """)

        params.extend([f"%{search}%"] * 4)

    if severity:
        clauses.append("severity = ?")
        params.append(severity)

    if scanner:
        clauses.append("scanner = ?")
        params.append(scanner)

    if status:
        clauses.append("status = ?")
        params.append(status)

    where = (
        " WHERE " + " AND ".join(clauses)
        if clauses
        else ""
    )

    with get_db() as con:

        rows = con.execute(
            """
            SELECT
                id,
                scanner,
                finding_id,
                title,
                severity,
                description,
                package,
                location,
                status,
                first_seen,
                last_seen
            FROM findings
            """
            + where
            + " ORDER BY "
            + SORT,
            params,
        ).fetchall()

        return [dict(row) for row in rows]


# ============================================================
# MAIN DASHBOARD
# ============================================================

@app.route("/")
def index():
    return render_template("index.html")


# ============================================================
# SUMMARY API
# ============================================================

@app.route("/api/summary")
def api_summary():

    with get_db() as con:

        total = con.execute(
            "SELECT COUNT(*) FROM findings"
        ).fetchone()[0]

        sev = con.execute("""
            SELECT severity, COUNT(*) n
            FROM findings
            GROUP BY severity
        """).fetchall()

        scanners = con.execute("""
            SELECT scanner, COUNT(*) n
            FROM findings
            GROUP BY scanner
        """).fetchall()

        statuses = con.execute("""
            SELECT status, COUNT(*) n
            FROM findings
            GROUP BY status
        """).fetchall()

        fixed = con.execute("""
            SELECT COUNT(*)
            FROM findings
            WHERE status = 'FIXED'
        """).fetchone()[0]

        active = con.execute("""
            SELECT COUNT(*)
            FROM findings
            WHERE status IN ('OPEN', 'IN PROGRESS')
        """).fetchone()[0]

        history = con.execute("""
            SELECT
                date(changed_at) day,
                COUNT(*) changes
            FROM finding_events
            GROUP BY date(changed_at)
            ORDER BY day DESC
            LIMIT 14
        """).fetchall()

        scans = con.execute("""
            SELECT
                id,
                scanner,
                report_name,
                findings_count,
                started_at,
                duration_seconds,
                status
            FROM scan_runs
            ORDER BY id DESC
            LIMIT 8
        """).fetchall()

        durations = con.execute("""
            SELECT AVG(duration_seconds)
            FROM scan_runs
            WHERE duration_seconds IS NOT NULL
        """).fetchone()[0]

        false_positive_count = con.execute("""
            SELECT COUNT(*)
            FROM findings
            WHERE status = 'FALSE POSITIVE'
        """).fetchone()[0]

        # MTTR: uniquement les findings actuellement FIXED.
        # On utilise le premier événement de résolution enregistré.
        mttr_days = con.execute("""
            SELECT AVG(
                julianday(fixed.first_fixed_at) -
                julianday(f.first_seen)
            )
            FROM findings f
            JOIN (
                SELECT
                    finding_id,
                    MIN(changed_at) AS first_fixed_at
                FROM finding_events
                WHERE new_status = 'FIXED'
                GROUP BY finding_id
            ) fixed ON fixed.finding_id = f.id
            WHERE f.status = 'FIXED'
              AND julianday(fixed.first_fixed_at) IS NOT NULL
              AND julianday(f.first_seen) IS NOT NULL
              AND julianday(fixed.first_fixed_at)
                  >= julianday(f.first_seen)
        """).fetchone()[0]

    return jsonify({
        "total": total,
        "fixed": fixed,
        "active": active,

        "resolution_rate": (
            round((fixed / total) * 100, 1)
            if total else 0
        ),

        "by_severity": {
            row["severity"]: row["n"]
            for row in sev
        },

        "by_scanner": {
            row["scanner"]: row["n"]
            for row in scanners
        },

        "by_status": {
            row["status"]: row["n"]
            for row in statuses
        },

        "status_history": [
            dict(row) for row in reversed(history)
        ],

        "recent_scans": [
            dict(row) for row in scans
        ],

        "average_scan_duration": (
            round(durations, 2)
            if durations is not None
            else None
        ),

        "mttr_days": (
            round(mttr_days, 2)
            if mttr_days is not None
            else None
        ),

        "false_positive_count": false_positive_count,

        "false_positive_rate": (
            round((false_positive_count / total) * 100, 1)
            if total else 0
        ),
    })


# ============================================================
# FINDINGS API
# ============================================================

@app.route("/api/findings")
def api_findings():

    try:
        page = max(
            1,
            int(request.args.get("page", 1))
        )

        per_page = min(
            100,
            max(1, int(request.args.get("per_page", 10)))
        )

    except ValueError:

        return jsonify({
            "error": "page/per_page must be integers"
        }), 400

    rows = filtered_findings(request.args)

    total = len(rows)

    pages = max(
        1,
        (total + per_page - 1) // per_page
    )

    page = min(page, pages)

    return jsonify({
        "items": rows[
            (page - 1) * per_page:
            page * per_page
        ],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    })


# ============================================================
# CSV EXPORT
# ============================================================

@app.route("/api/findings/export")
def export_findings():

    rows = filtered_findings(request.args)

    cols = [
        "id",
        "scanner",
        "finding_id",
        "title",
        "severity",
        "status",
        "package",
        "location",
        "description",
        "first_seen",
        "last_seen",
    ]

    stream = io.StringIO()

    writer = csv.DictWriter(
        stream,
        fieldnames=cols
    )

    writer.writeheader()
    writer.writerows(rows)

    return Response(
        "\ufeff" + stream.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
            "attachment; filename=vanta-findings.csv"
        },
    )


# ============================================================
# UPDATE FINDING STATUS
# ============================================================

@app.route(
    "/api/findings/<int:finding_id>/status",
    methods=["PATCH"]
)
def update_status(finding_id):

    data = request.get_json(silent=True) or {}

    status = str(
        data.get("status", "")
    ).strip().upper()

    comment = str(
        data.get("comment", "")
    ).strip()[:2000]

    if status not in STATUSES:

        return jsonify({
            "error": "Invalid status",
            "allowed": sorted(STATUSES),
        }), 400

    with get_db() as con:

        row = con.execute(
            "SELECT status FROM findings WHERE id=?",
            (finding_id,),
        ).fetchone()

        if row is None:

            return jsonify({
                "error": "Finding not found"
            }), 404

        old = row["status"]

        if old != status or comment:

            con.execute(
                """
                UPDATE findings
                SET status=?
                WHERE id=?
                """,
                (status, finding_id),
            )

            con.execute(
                """
                INSERT INTO finding_events
                (finding_id, old_status, new_status, comment)
                VALUES (?, ?, ?, ?)
                """,
                (finding_id, old, status, comment),
            )

    return jsonify({
        "success": True,
        "finding_id": finding_id,
        "old_status": old,
        "status": status,
    })


# ============================================================
# FINDING HISTORY
# ============================================================

@app.route("/api/findings/<int:finding_id>/history")
def finding_history(finding_id):

    with get_db() as con:

        finding = con.execute(
            "SELECT id FROM findings WHERE id=?",
            (finding_id,),
        ).fetchone()

        if finding is None:
            return jsonify({
                "error": "Finding not found"
            }), 404

        rows = con.execute(
            """
            SELECT
                old_status,
                new_status,
                comment,
                changed_at
            FROM finding_events
            WHERE finding_id=?
            ORDER BY id DESC
            """,
            (finding_id,),
        ).fetchall()

    return jsonify([
        dict(row) for row in rows
    ])


# ============================================================
# SCAN HISTORY
# ============================================================

@app.route("/api/scans")
def api_scans():

    with get_db() as con:

        rows = con.execute(
            """
            SELECT *
            FROM scan_runs
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()

    return jsonify([
        dict(row) for row in rows
    ])


# ============================================================
# GITHUB ACTIONS SYNCHRONIZATION
# ============================================================

@app.route("/api/github/sync", methods=["POST"])
def github_sync():

    # Local access only
    if request.remote_addr not in (
        "127.0.0.1",
        "::1"
    ):
        return jsonify({
            "error": "Local access only"
        }), 403

    # Same-origin request check
    origin = request.headers.get("Origin")

    expected_origin = request.host_url.rstrip("/")

    if (
        not origin
        or origin.rstrip("/") != expected_origin
    ):
        return jsonify({
            "error": "Invalid request origin"
        }), 403

    # Prevent concurrent synchronization
    if not sync_lock.acquire(blocking=False):

        return jsonify({
            "error": "Synchronization already running"
        }), 409

    try:

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "security.collector.github_artifacts",
            ],

            cwd=PROJECT_ROOT,

            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

        try:

            data = json.loads(result.stdout)

        except (json.JSONDecodeError, TypeError):

            return jsonify({
                "error": "Invalid synchronizer response",
                "details": result.stderr[-2000:],
            }), 500

        if result.returncode != 0:

            return jsonify(data), 500

        return jsonify(data)

    except subprocess.TimeoutExpired:

        return jsonify({
            "error": "Synchronization timed out"
        }), 504

    except Exception as error:

        app.logger.exception(
            "GitHub synchronization failed"
        )

        return jsonify({
            "error": str(error)
        }), 500

    finally:

        sync_lock.release()


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/health")
@app.route("/api/health")
def health():

    try:
        with get_db() as con:
            con.execute("SELECT 1")

        database_status = True

    except sqlite3.Error:
        database_status = False

    return jsonify({
        "status": "online" if database_status else "unhealthy",
        "database": database_status,
    }), 200 if database_status else 503


# ============================================================
# APPLICATION START
# ============================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5050,
        debug=False,
    )
