import os
import sqlite3
from pathlib import Path


class SecurityDatabase:
    """Manage the SQLite database for security findings."""

    def __init__(self, database_path=None):
        if database_path is None:
            database_path = os.environ.get(
                "VANTA_DB_PATH",
                str(Path(__file__).resolve().parent / "security.db")
            )
        self.database_path = Path(database_path).expanduser().resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self):
        with self.connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanner TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    package TEXT,
                    location TEXT,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(scanner, finding_id, package, location)
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_findings_severity
                ON findings(severity)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_findings_scanner
                ON findings(scanner)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_findings_status
                ON findings(status)
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS finding_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id INTEGER NOT NULL,
                    old_status TEXT,
                    new_status TEXT NOT NULL,
                    comment TEXT DEFAULT '',
                    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanner TEXT NOT NULL,
                    report_name TEXT DEFAULT '',
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    duration_seconds REAL,
                    status TEXT NOT NULL DEFAULT 'COMPLETED'
                )
            """)
            connection.execute("CREATE INDEX IF NOT EXISTS idx_finding_events_finding ON finding_events(finding_id)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_scan_runs_started ON scan_runs(started_at)")

    def insert_findings(self, findings):
        inserted = 0
        updated = 0

        with self.connect() as connection:
            for finding in findings:
                if finding["scanner"] == "owasp-zap":
                    cursor = connection.execute("""
                        SELECT id, description FROM findings
                        WHERE scanner = ?
                          AND finding_id = ?
                          AND package = ?
                        ORDER BY id
                        LIMIT 1
                    """, (
                        finding["scanner"],
                        finding["finding_id"],
                        finding.get("package", ""),
                    ))
                else:
                    cursor = connection.execute("""
                        SELECT id FROM findings
                        WHERE scanner = ?
                          AND finding_id = ?
                          AND package = ?
                          AND location = ?
                    """, (
                        finding["scanner"],
                        finding["finding_id"],
                        finding.get("package", ""),
                        finding.get("location", ""),
                    ))

                existing = cursor.fetchone()

                if existing:
                    description = finding.get("description", "")

                    # Pour ZAP, fusionner les URL du rapport actuel
                    # avec celles déjà enregistrées.
                    if finding["scanner"] == "owasp-zap":
                        import re

                        previous_description = existing["description"] or ""
                        combined = previous_description + "\n" + description

                        urls = set(
                            re.findall(r'https?://[^\s<>\"]+', combined)
                        )
                        urls = {
                            url.rstrip(".,;)")
                            for url in urls
                        }

                        # Conserver le texte descriptif du nouveau rapport
                        description = re.split(
                            r"\n\s*Instances détectées\s*:\s*",
                            description,
                            maxsplit=1
                        )[0].strip()

                        if urls:
                            description += "\n\nInstances détectées :\n"
                            description += "\n".join(
                                f"- {url}" for url in sorted(urls)
                            )

                    connection.execute("""
                        UPDATE findings
                        SET title = ?,
                            severity = ?,
                            description = ?,
                            last_seen = ?,
                            location = ?
                        WHERE id = ?
                    """, (
                        finding["title"],
                        finding["severity"],
                        description,
                        finding["first_seen"],
                        finding.get("location", ""),
                        existing["id"],
                    ))
                    updated += 1

                else:
                    connection.execute("""
                        INSERT INTO findings (
                            scanner, finding_id, title, severity,
                            description, package, location,
                            status, first_seen, last_seen
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        finding["scanner"],
                        finding["finding_id"],
                        finding["title"],
                        finding["severity"],
                        finding.get("description", ""),
                        finding.get("package", ""),
                        finding.get("location", ""),
                        finding.get("status", "OPEN"),
                        finding["first_seen"],
                        finding["first_seen"],
                    ))
                    inserted += 1

        return {"inserted": inserted, "updated": updated}

    def record_scan_run(self, scanner, report_name, findings_count, duration_seconds=None, status="COMPLETED"):
        with self.connect() as connection:
            connection.execute("""
                INSERT INTO scan_runs (scanner, report_name, findings_count, duration_seconds, status)
                VALUES (?, ?, ?, ?, ?)
            """, (scanner, report_name, findings_count, duration_seconds, status))

    def get_all_findings(self):
        with self.connect() as connection:
            rows = connection.execute("""
                SELECT * FROM findings
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 1
                        WHEN 'HIGH' THEN 2
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 4
                        WHEN 'INFO' THEN 5
                        ELSE 6
                    END,
                    scanner,
                    title
            """).fetchall()

        return [dict(row) for row in rows]

    def get_summary(self):
        with self.connect() as connection:
            total = connection.execute("""
                SELECT COUNT(*) FROM findings
            """).fetchone()[0]

            by_severity = connection.execute("""
                SELECT severity, COUNT(*) AS total
                FROM findings
                GROUP BY severity
            """).fetchall()

            by_scanner = connection.execute("""
                SELECT scanner, COUNT(*) AS total
                FROM findings
                GROUP BY scanner
            """).fetchall()

            by_status = connection.execute("""
                SELECT status, COUNT(*) AS total
                FROM findings
                GROUP BY status
            """).fetchall()

        return {
            "total": total,
            "by_severity": {
                row["severity"]: row["total"] for row in by_severity
            },
            "by_scanner": {
                row["scanner"]: row["total"] for row in by_scanner
            },
            "by_status": {
                row["status"]: row["total"] for row in by_status
            },
        }
