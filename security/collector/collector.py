import argparse
import json
import time
from pathlib import Path

from security.collector.parser import ReportParser
from security.collector.normalizer import VulnerabilityNormalizer
from security.collector.database import SecurityDatabase


def collect_report(scanner, report_path, database):
    print(f"\nTraitement du rapport : {report_path}")
    print(f"Scanner : {scanner}")

    started = time.perf_counter()
    parsed_report = ReportParser.parse(report_path, scanner)

    findings = VulnerabilityNormalizer.normalize(
        scanner,
        parsed_report["data"],
    )

    result = database.insert_findings(findings)
    duration = round(time.perf_counter() - started, 3)
    database.record_scan_run(scanner, str(report_path.name), len(findings), duration)

    print(f"Format détecté : {parsed_report['format']}")
    print(f"Résultats normalisés : {len(findings)}")
    print(f"Nouvelles vulnérabilités : {result['inserted']}")
    print(f"Vulnérabilités mises à jour : {result['updated']}")

    return len(findings)


def main():
    parser = argparse.ArgumentParser(
        description="Centralisation des rapports de sécurité DevSecOps"
    )

    parser.add_argument(
        "--report",
        required=True,
        help="Chemin du rapport JSON",
    )

    parser.add_argument(
        "--scanner",
        required=True,
        choices=["trivy", "trivy-image", "trivy-dependency",
                 "checkov", "zap", "owasp-zap", "gitleaks", "semgrep"],
        help="Nom du scanner",
    )

    args = parser.parse_args()

    report_path = Path(args.report)

    if not report_path.is_file():
        raise FileNotFoundError(f"Rapport introuvable : {report_path}")

    database = SecurityDatabase()

    collect_report(
        args.scanner,
        report_path,
        database,
    )

    print("\n" + "=" * 45)
    print("RESUME GLOBAL DE LA BASE DE SECURITE")
    print("=" * 45)

    summary = database.get_summary()

    print(f"Total des vulnérabilités : {summary['total']}")

    print("\nRépartition par sévérité :")
    print(json.dumps(summary["by_severity"], indent=4))

    print("\nRépartition par scanner :")
    print(json.dumps(summary["by_scanner"], indent=4))

    print("\nRépartition par statut :")
    print(json.dumps(summary["by_status"], indent=4))


if __name__ == "__main__":
    main()
