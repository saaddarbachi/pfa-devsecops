#!/usr/bin/env python3

"""VANTA - Docker Compose Infrastructure Security Validator."""

import argparse
import json
import re
import sys
from pathlib import Path

import yaml


def validate_compose(compose_path):
    """Validate security controls in a Docker Compose configuration."""

    path = Path(compose_path)
    checks = []

    def add_check(name, passed, details):
        checks.append({
            "check": name,
            "status": "PASS" if passed else "FAIL",
            "details": details,
        })

    try:
        with path.open("r", encoding="utf-8") as file:
            config = yaml.safe_load(file) or {}
    except (OSError, yaml.YAMLError) as exc:
        return {
            "target": str(path),
            "status": "ERROR",
            "error": str(exc),
            "checks": [],
        }

    services = config.get("services", {})
    if not isinstance(services, dict) or not services:
        return {
            "target": str(path),
            "status": "FAIL",
            "error": "No valid services found.",
            "checks": [],
        }

    for service_name, service in services.items():
        if not isinstance(service, dict):
            add_check(
                f"{service_name}: valid service definition",
                False,
                "Service definition must be a mapping.",
            )
            continue

        prefix = f"{service_name}: "

        image = str(service.get("image", ""))
        add_check(
            prefix + "immutable image digest",
            bool(re.search(r"@sha256:[a-fA-F0-9]{64}$", image)),
            image or "Image is not defined.",
        )

        user = str(service.get("user", "")).strip()
        add_check(
            prefix + "non-root user",
            bool(user) and user not in {"0", "0:0", "root"},
            user or "Explicit non-root user is not configured.",
        )

        security_options = service.get("security_opt", [])
        if isinstance(security_options, str):
            security_options = [security_options]

        add_check(
            prefix + "no-new-privileges",
            any(
                str(option).lower() == "no-new-privileges:true"
                for option in security_options
            ),
            str(security_options),
        )

        capabilities = service.get("cap_drop", [])
        if isinstance(capabilities, str):
            capabilities = [capabilities]

        add_check(
            prefix + "drop all Linux capabilities",
            any(str(cap).upper() == "ALL" for cap in capabilities),
            str(capabilities),
        )

        add_check(
            prefix + "read-only root filesystem",
            service.get("read_only") is True,
            f"read_only={service.get('read_only')}",
        )

        volumes = service.get("volumes", [])
        data_volume = False

        for volume in volumes:
            if isinstance(volume, str):
                target = volume.split(":")
                if len(target) >= 2 and target[1] == "/data":
                    data_volume = True
            elif isinstance(volume, dict):
                if volume.get("target") == "/data":
                    data_volume = True

        add_check(
            prefix + "persistent /data volume",
            data_volume,
            str(volumes),
        )

        ports = service.get("ports", [])
        localhost_only = bool(ports)

        for port in ports:
            if isinstance(port, str):
                host_ip = port.split(":")[0] if port.count(":") >= 2 else ""
            elif isinstance(port, dict):
                host_ip = port.get("host_ip", "")
            else:
                host_ip = ""

            if host_ip != "127.0.0.1":
                localhost_only = False

        add_check(
            prefix + "localhost-only port exposure",
            localhost_only,
            str(ports),
        )

        add_check(
            prefix + "healthcheck configured",
            isinstance(service.get("healthcheck"), dict)
            and bool(service["healthcheck"].get("test")),
            str(service.get("healthcheck", {})),
        )

        tmpfs = service.get("tmpfs", [])
        if isinstance(tmpfs, str):
            tmpfs = [tmpfs]

        protected_tmpfs = any(
            isinstance(entry, str)
            and entry.startswith("/tmp:")
            and "noexec" in entry
            and "nosuid" in entry
            for entry in tmpfs
        )

        add_check(
            prefix + "protected temporary filesystem",
            protected_tmpfs,
            str(tmpfs),
        )

    passed = sum(check["status"] == "PASS" for check in checks)
    failed = sum(check["status"] == "FAIL" for check in checks)

    return {
        "target": str(path),
        "status": "PASS" if failed == 0 else "FAIL",
        "summary": {
            "total": len(checks),
            "passed": passed,
            "failed": failed,
        },
        "checks": checks,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Validate VANTA Docker Compose security controls."
    )
    parser.add_argument(
        "-f",
        "--file",
        default="infra/staging/docker-compose.yml",
        help="Docker Compose file to validate.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="iac-security-report.json",
        help="JSON report output path.",
    )

    args = parser.parse_args()
    report = validate_compose(args.file)

    output_path = Path(args.output)
    output_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2, ensure_ascii=False))

    if report["status"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
