from datetime import datetime, timezone
import re
from html import unescape


class VulnerabilityNormalizer:
    """Normalize security findings from different scanners."""

    SEVERITY_MAP = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "INFO": "INFO",
        "INFORMATIONAL": "INFO",
        "UNKNOWN": "UNKNOWN",
        "ERROR": "UNKNOWN",
    }

    @classmethod
    def normalize_severity(cls, severity):
        if not severity:
            return "UNKNOWN"

        value = str(severity).strip().upper()

        if value.startswith("INFORMATIONAL"):
            return "INFO"

        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if value.startswith(level):
                return level

        return cls.SEVERITY_MAP.get(value, "UNKNOWN")

    @staticmethod
    def create_finding(
        scanner,
        finding_id,
        title,
        severity,
        description="",
        package="",
        location="",
    ):
        return {
            "scanner": scanner.lower(),
            "finding_id": str(finding_id or "UNKNOWN"),
            "title": str(title or "Untitled finding"),
            "severity": VulnerabilityNormalizer.normalize_severity(severity),
            "description": str(description or ""),
            "package": str(package or ""),
            "location": str(location or ""),
            "status": "OPEN",
            "first_seen": datetime.now(timezone.utc).isoformat(),
        }

    @classmethod
    def normalize_trivy(cls, report, scanner="trivy"):
        findings = []

        for result in report.get("Results") or []:
            for vulnerability in result.get("Vulnerabilities") or []:
                findings.append(
                    cls.create_finding(
                        scanner=scanner,
                        finding_id=vulnerability.get("VulnerabilityID"),
                        title=vulnerability.get("Title"),
                        severity=vulnerability.get("Severity"),
                        description=vulnerability.get("Description"),
                        package=vulnerability.get("PkgName"),
                        location=result.get("Target"),
                    )
                )

        return findings

    @classmethod
    def normalize_checkov(cls, report):
        findings = []

        results = report.get("results") or {}

        for check in results.get("failed_checks") or []:
            findings.append(
                cls.create_finding(
                    scanner="checkov",
                    finding_id=check.get("check_id"),
                    title=check.get("check_name"),
                    severity=check.get("severity"),
                    description=(
                        check.get("description")
                        or check.get("guideline")
                        or ""
                    ),
                    location=check.get("file_path"),
                )
            )

        return findings

    @classmethod
    def normalize_zap(cls, report):
        grouped = {}

        for site in report.get("site") or []:
            for alert in site.get("alerts") or []:
                plugin_id = str(alert.get("pluginid") or "UNKNOWN")

                if plugin_id not in grouped:
                    grouped[plugin_id] = {
                        "alert": alert,
                        "instances": set(),
                    }

                for instance in alert.get("instances") or []:
                    uri = instance.get("uri", "")
                    if uri:
                        grouped[plugin_id]["instances"].add(uri)

        findings = []

        for plugin_id, item in grouped.items():
            alert = item["alert"]
            urls = sorted(item["instances"])

            description = str(alert.get("desc") or "")
            description = unescape(description)
            description = re.sub(
                r"<br\s*/?>|</p>|</div>|</li>",
                "\n",
                description,
                flags=re.IGNORECASE
            )
            description = re.sub(r"<[^>]+>", "", description)
            description = re.sub(r"\n{3,}", "\n\n", description)
            description = description.strip()
            if urls:
                description += "\n\nInstances détectées :\n"
                description += "\n".join(f"- {url}" for url in urls)

            findings.append(
                cls.create_finding(
                    scanner="owasp-zap",
                    finding_id=plugin_id,
                    title=alert.get("name"),
                    severity=alert.get("riskdesc"),
                    description=description,
                    location="Grouped ZAP alert",
                )
            )

        return findings

    @classmethod
    def normalize_gitleaks(cls, report):
        findings = []

        for run in report.get("runs") or []:
            for result in run.get("results") or []:
                rule_id = result.get("ruleId") or "unknown-secret"
                description = f"Secret détecté par Gitleaks (règle : {rule_id})."

                locations = result.get("locations") or [{}]

                for item in locations:
                    physical = item.get("physicalLocation") or {}
                    artifact = physical.get("artifactLocation") or {}
                    region = physical.get("region") or {}

                    file_path = artifact.get("uri") or "Unknown file"
                    line = region.get("startLine")
                    location = f"{file_path}:{line}" if line else file_path

                    level = str(result.get("level") or "warning").lower()
                    severity = {
                        "error": "HIGH",
                        "warning": "MEDIUM",
                        "note": "LOW",
                    }.get(level, "UNKNOWN")

                    findings.append(
                        cls.create_finding(
                            scanner="gitleaks",
                            finding_id=f"{rule_id}:{location}",
                            title=f"Secret detected: {rule_id}",
                            severity=severity,
                            description=description,
                            location=location,
                        )
                    )

        return findings

    @classmethod
    def normalize_semgrep(cls, report):
        findings = []

        severity_map = {
            "ERROR": "HIGH",
            "WARNING": "MEDIUM",
            "INFO": "LOW",
        }

        for result in report.get("results") or []:
            check_id = result.get("check_id") or "unknown-rule"
            extra = result.get("extra") or {}
            start = result.get("start") or {}

            file_path = result.get("path") or "Unknown file"
            line = start.get("line")
            location = f"{file_path}:{line}" if line else file_path

            metadata = extra.get("metadata") or {}
            severity = severity_map.get(
                str(extra.get("severity") or "").upper(),
                "UNKNOWN",
            )

            findings.append(
                cls.create_finding(
                    scanner="semgrep",
                    finding_id=f"{check_id}:{location}",
                    title=check_id,
                    severity=severity,
                    description=extra.get("message") or metadata.get("shortDescription") or "",
                    location=location,
                )
            )

        return findings

    @classmethod
    def normalize(cls, scanner, report):
        scanner = scanner.lower()

        if scanner in {"trivy", "trivy-dependency", "trivy-image"}:
            return cls.normalize_trivy(report, scanner=scanner)

        if scanner == "checkov":
            return cls.normalize_checkov(report)

        if scanner == "gitleaks":
            return cls.normalize_gitleaks(report)

        if scanner == "semgrep":
            return cls.normalize_semgrep(report)

        if scanner in {"zap", "owasp-zap"}:
            return cls.normalize_zap(report)

        raise ValueError(f"Unsupported scanner: {scanner}")
