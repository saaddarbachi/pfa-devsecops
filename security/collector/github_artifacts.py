import argparse
import json
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from security.collector.database import SecurityDatabase
from security.collector.parser import ReportParser
from security.collector.normalizer import VulnerabilityNormalizer


REPOSITORY = "saaddarbachi/pfa-devsecops"
BRANCH = "main"

# Artefact GitHub : scanner VANTA, fichier attendu
ARTIFACTS = {
    "trivy-docker-image-report": ("trivy-image", "trivy-image-results.json"),
    "trivy-dependency-report": ("trivy-dependency", "trivy-results.json"),
    "checkov-security-report": ("checkov", "checkov-results.json"),
    "owasp-zap-dast-report": ("owasp-zap", "zap-report.json"),
    "staging-dast-reports": ("owasp-zap", "staging-zap-report.json"),
    "semgrep-sast-report": ("semgrep", "semgrep-results.json"),
    "gitleaks-results.sarif": ("gitleaks", "results.sarif"),
}

MAX_REPORT_SIZE = 25 * 1024 * 1024


def gh_api(endpoint):
    result = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(result.stdout)


def latest_successful_run():
    data = gh_api(
        f"repos/{REPOSITORY}/actions/runs"
        f"?branch={BRANCH}&status=success&per_page=20"
    )

    runs = [
        run for run in data.get("workflow_runs", [])
        if run.get("conclusion") == "success"
        and run.get("head_branch") == BRANCH
        and run.get("event") == "push"
    ]

    if not runs:
        raise RuntimeError("Aucun workflow push réussi trouvé sur main.")

    return runs[0]


def ensure_import_table(database):
    with database.connect() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS github_artifact_imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository TEXT NOT NULL,
                workflow_run_id INTEGER NOT NULL,
                artifact_id INTEGER NOT NULL,
                artifact_name TEXT NOT NULL,
                scanner TEXT NOT NULL,
                status TEXT NOT NULL,
                imported_at TEXT,
                error TEXT DEFAULT '',
                UNIQUE(repository, workflow_run_id, artifact_id)
            )
        """)


def claim_artifact(database, run_id, artifact, scanner):
    now = datetime.now(timezone.utc).isoformat()

    with database.connect() as con:
        existing = con.execute("""
            SELECT id, status, imported_at
            FROM github_artifact_imports
            WHERE repository=? AND workflow_run_id=? AND artifact_id=?
        """, (REPOSITORY, run_id, artifact["id"])).fetchone()

        if existing and existing["status"] == "COMPLETED":
            return False

        if existing and existing["status"] == "PROCESSING":
            # Autoriser la reprise si un ancien processus s'est interrompu.
            try:
                started = datetime.fromisoformat(existing["imported_at"])
                age = (datetime.now(timezone.utc) - started).total_seconds()
            except (TypeError, ValueError):
                age = 0

            if age < 1800:
                return False

        if existing:
            con.execute("""
                UPDATE github_artifact_imports
                SET status='PROCESSING', imported_at=?, error=''
                WHERE id=?
            """, (now, existing["id"]))
        else:
            con.execute("""
                INSERT INTO github_artifact_imports
                (repository, workflow_run_id, artifact_id, artifact_name,
                 scanner, status, imported_at)
                VALUES (?, ?, ?, ?, ?, 'PROCESSING', ?)
            """, (
                REPOSITORY, run_id, artifact["id"],
                artifact["name"], scanner, now
            ))

        return True


def finish_artifact(database, run_id, artifact_id, status, error=""):
    imported_at = datetime.now(timezone.utc).isoformat()

    with database.connect() as con:
        con.execute("""
            UPDATE github_artifact_imports
            SET status=?, imported_at=?, error=?
            WHERE repository=? AND workflow_run_id=? AND artifact_id=?
        """, (
            status, imported_at, error[:2000],
            REPOSITORY, run_id, artifact_id
        ))


def download_artifact(run_id, artifact_name, destination):
    subprocess.run(
        [
            "gh", "run", "download", str(run_id),
            "--repo", REPOSITORY,
            "--name", artifact_name,
            "--dir", str(destination),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
    )


def find_report(directory, expected_name):
    matches = list(directory.rglob(expected_name))

    if len(matches) != 1:
        raise RuntimeError(
            f"Fichier {expected_name} attendu une seule fois, "
            f"{len(matches)} trouvé(s)."
        )

    report = matches[0]

    if not report.is_file() or report.stat().st_size > MAX_REPORT_SIZE:
        raise RuntimeError("Rapport invalide ou taille supérieure à 25 Mo.")

    return report


def import_report(database, scanner, report_path):
    parsed = ReportParser.parse(report_path, scanner)
    findings = VulnerabilityNormalizer.normalize(
        scanner, parsed["data"]
    )

    # Séparer les résultats OWASP ZAP de production et de staging.
    if scanner == "owasp-zap" and report_path.name == "staging-zap-report.json":
        for finding in findings:
            finding["package"] = "staging"

    result = database.insert_findings(findings)
    database.record_scan_run(
        scanner=scanner,
        report_name=report_path.name,
        findings_count=len(findings),
        status="COMPLETED",
    )

    return {
        "scanner": scanner,
        "report": report_path.name,
        "findings": len(findings),
        "inserted": result["inserted"],
        "updated": result["updated"],
    }

def synchronize():
    database = SecurityDatabase()
    ensure_import_table(database)

    run = latest_successful_run()
    run_id = run["id"]

    artifacts_data = gh_api(
        f"repos/{REPOSITORY}/actions/runs/{run_id}/artifacts"
    )
    artifacts = {
        item["name"]: item
        for item in artifacts_data.get("artifacts", [])
        if not item.get("expired", True)
    }

    results = []
    skipped = []
    errors = []

    with tempfile.TemporaryDirectory(prefix="vanta-gh-") as temp:
        root = Path(temp)

        for artifact_name, (scanner, expected_file) in ARTIFACTS.items():
            artifact = artifacts.get(artifact_name)

            if not artifact:
                errors.append({
                    "artifact": artifact_name,
                    "error": "Artefact absent ou expiré.",
                })
                continue

            if not claim_artifact(database, run_id, artifact, scanner):
                skipped.append(artifact_name)
                continue

            try:
                destination = root / str(artifact["id"])
                destination.mkdir(parents=True, exist_ok=True)

                download_artifact(run_id, artifact_name, destination)
                report_path = find_report(destination, expected_file)

                result = import_report(database, scanner, report_path)
                result["artifact"] = artifact_name
                results.append(result)

                finish_artifact(
                    database, run_id, artifact["id"], "COMPLETED"
                )

            except Exception as error:
                message = str(error)
                finish_artifact(
                    database, run_id, artifact["id"], "FAILED", message
                )
                errors.append({
                    "artifact": artifact_name,
                    "error": message,
                })

    return {
        "repository": REPOSITORY,
        "workflow_run_id": run_id,
        "commit": run.get("head_sha"),
        "imported": results,
        "skipped": skipped,
        "errors": errors,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Synchronize VANTA with GitHub Actions artifacts."
    )
    parser.parse_args()

    try:
        result = synchronize()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if result["errors"]:
            raise SystemExit(1)
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() if error.stderr else str(error)
        raise SystemExit(f"GitHub CLI error: {detail}")
    except Exception as error:
        raise SystemExit(f"Synchronization failed: {error}")


if __name__ == "__main__":
    main()
