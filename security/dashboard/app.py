from pathlib import Path
import csv, io, sqlite3
from flask import Flask, jsonify, render_template, request, Response

app = Flask(__name__)
DB_PATH = Path(__file__).resolve().parents[1] / "collector" / "security.db"
STATUSES = {"OPEN", "IN PROGRESS", "FIXED", "FALSE POSITIVE"}
SORT = "CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 WHEN 'INFO' THEN 5 ELSE 6 END, id DESC"

def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def ensure_schema():
    with get_db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS finding_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL,
            old_status TEXT, new_status TEXT NOT NULL,
            comment TEXT DEFAULT '',
            changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanner TEXT NOT NULL,
            report_name TEXT DEFAULT '',
            findings_count INTEGER NOT NULL DEFAULT 0,
            started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            duration_seconds REAL,
            status TEXT NOT NULL DEFAULT 'COMPLETED'
        )""")
        con.execute("CREATE INDEX IF NOT EXISTS idx_finding_events_finding ON finding_events(finding_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_scan_runs_started ON scan_runs(started_at)")

ensure_schema()

def filtered_findings(args):
    clauses, params = [], []
    search = args.get("search", "").strip()
    severity = args.get("severity", "").strip().upper()
    scanner = args.get("scanner", "").strip().lower()
    status = args.get("status", "").strip().upper()
    if search:
        clauses.append("(title LIKE ? OR finding_id LIKE ? OR package LIKE ? OR location LIKE ?)")
        params.extend([f"%{search}%"] * 4)
    if severity:
        clauses.append("severity = ?"); params.append(severity)
    if scanner:
        clauses.append("scanner = ?"); params.append(scanner)
    if status:
        clauses.append("status = ?"); params.append(status)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with get_db() as con:
        return [dict(r) for r in con.execute(
            "SELECT id,scanner,finding_id,title,severity,description,package,location,status,first_seen,last_seen "
            "FROM findings" + where + " ORDER BY " + SORT, params).fetchall()]

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/summary")
def api_summary():
    with get_db() as con:
        total = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        sev = con.execute("SELECT severity,COUNT(*) n FROM findings GROUP BY severity").fetchall()
        scanners = con.execute("SELECT scanner,COUNT(*) n FROM findings GROUP BY scanner").fetchall()
        statuses = con.execute("SELECT status,COUNT(*) n FROM findings GROUP BY status").fetchall()
        fixed = con.execute("SELECT COUNT(*) FROM findings WHERE status='FIXED'").fetchone()[0]
        active = con.execute("SELECT COUNT(*) FROM findings WHERE status IN ('OPEN','IN PROGRESS')").fetchone()[0]
        history = con.execute("""SELECT date(changed_at) day, COUNT(*) changes
            FROM finding_events GROUP BY date(changed_at) ORDER BY day DESC LIMIT 14""").fetchall()
        scans = con.execute("""SELECT id,scanner,report_name,findings_count,started_at,duration_seconds,status
            FROM scan_runs ORDER BY id DESC LIMIT 8""").fetchall()
        durations = con.execute("SELECT AVG(duration_seconds) FROM scan_runs WHERE duration_seconds IS NOT NULL").fetchone()[0]
    return jsonify({
        "total": total, "fixed": fixed, "active": active,
        "resolution_rate": round((fixed / total) * 100, 1) if total else 0,
        "by_severity": {r["severity"]: r["n"] for r in sev},
        "by_scanner": {r["scanner"]: r["n"] for r in scanners},
        "by_status": {r["status"]: r["n"] for r in statuses},
        "status_history": [dict(r) for r in reversed(history)],
        "recent_scans": [dict(r) for r in scans],
        "average_scan_duration": round(durations, 2) if durations is not None else None
    })

@app.route("/api/findings")
def api_findings():
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 10))))
    except ValueError:
        return jsonify({"error":"page/per_page must be integers"}), 400
    rows = filtered_findings(request.args)
    total = len(rows); pages = max(1, (total + per_page - 1)//per_page)
    page = min(page, pages)
    return jsonify({"items":rows[(page-1)*per_page:page*per_page],
                    "total":total,"page":page,"per_page":per_page,"pages":pages})

@app.route("/api/findings/export")
def export_findings():
    rows = filtered_findings(request.args)
    cols = ["id","scanner","finding_id","title","severity","status","package","location","description","first_seen","last_seen"]
    stream = io.StringIO(); writer = csv.DictWriter(stream, fieldnames=cols)
    writer.writeheader(); writer.writerows(rows)
    return Response("\ufeff"+stream.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition":"attachment; filename=vanta-findings.csv"})

@app.route("/api/findings/<int:finding_id>/status", methods=["PATCH"])
def update_status(finding_id):
    data = request.get_json(silent=True) or {}
    status = str(data.get("status","")).strip().upper()
    comment = str(data.get("comment","")).strip()[:2000]
    if status not in STATUSES:
        return jsonify({"error":"Invalid status","allowed":sorted(STATUSES)}), 400
    with get_db() as con:
        row = con.execute("SELECT status FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            return jsonify({"error":"Finding not found"}), 404
        old = row["status"]
        if old != status or comment:
            con.execute("UPDATE findings SET status=? WHERE id=?", (status,finding_id))
            con.execute("INSERT INTO finding_events (finding_id,old_status,new_status,comment) VALUES (?,?,?,?)",
                        (finding_id,old,status,comment))
    return jsonify({"success":True,"finding_id":finding_id,"old_status":old,"status":status})

@app.route("/api/findings/<int:finding_id>/history")
def finding_history(finding_id):
    with get_db() as con:
        rows = con.execute("""SELECT old_status,new_status,comment,changed_at
            FROM finding_events WHERE finding_id=? ORDER BY id DESC""", (finding_id,)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/scans")
def api_scans():
    with get_db() as con:
        rows = con.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/health")
def health():
    return jsonify({"status":"online","database":DB_PATH.exists()})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)
