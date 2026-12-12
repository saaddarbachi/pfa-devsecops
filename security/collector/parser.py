import json
from pathlib import Path


class ReportParser:
    """Load security reports in JSON or SARIF format."""

    SUPPORTED_FORMATS = {"json", "sarif"}

    @staticmethod
    def load_file(file_path):
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"Report not found: {path}")

        if path.suffix.lower() not in {".json", ".sarif"}:
            raise ValueError(f"Unsupported report extension: {path.suffix}")

        try:
            with path.open("r", encoding="utf-8") as report_file:
                data = json.load(report_file)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON report: {path}") from error

        if not isinstance(data, dict):
            raise ValueError("Report root must be a JSON object")

        return data

    @staticmethod
    def detect_format(data):
        if "runs" in data and isinstance(data["runs"], list):
            return "sarif"

        return "json"

    @classmethod
    def parse(cls, file_path, scanner):
        data = cls.load_file(file_path)
        report_format = cls.detect_format(data)

        return {
            "scanner": scanner.lower(),
            "format": report_format,
            "file": Path(file_path).name,
            "data": data,
        }
