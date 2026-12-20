
import csv
import io

import pytest

from security.collector.database import SecurityDatabase
from security.dashboard import app as dashboard


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test-security.db"
    database = SecurityDatabase(test_db)

    monkeypatch.setattr(dashboard, "DB_PATH", test_db)
    dashboard.app.config["TESTING"] = True

    # Seed isolated test findings.
    with database.connect() as con:
        con.executemany(
            """
            INSERT INTO findings (
                scanner, finding_id, title, severity,
                description, package, location, status,
                first_seen, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "trivy-image", "TEST-001", "Critical test finding",
                    "HIGH", "Test description", "test-package",
                    "image:test", "OPEN", "2026-12-13", "2026-12-13",
                ),
                (
                    "checkov", "TEST-002", "Medium test finding",
                    "MEDIUM", "Another description", "test-resource",
                    "infra:test", "OPEN", "2026-12-13", "2026-12-13",
                ),
            ],
        )

    with dashboard.app.test_client() as test_client:
        yield test_client


def test_dashboard_home(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.content_type.startswith("text/html")


@pytest.mark.parametrize("endpoint", ["/health", "/api/health"])
def test_health_endpoints(client, endpoint):
    response = client.get(endpoint)

    assert response.status_code == 200
    assert response.get_json()["status"] == "online"
    assert response.get_json()["database"] is True


def test_summary_api(client):
    response = client.get("/api/summary")

    assert response.status_code == 200
    data = response.get_json()

    assert data["total"] == 2
    assert data["active"] == 2
    assert data["fixed"] == 0
    assert data["by_severity"]["HIGH"] == 1
    assert data["by_severity"]["MEDIUM"] == 1


def test_findings_api_and_pagination(client):
    response = client.get("/api/findings?per_page=1&page=1")

    assert response.status_code == 200
    data = response.get_json()

    assert data["total"] == 2
    assert data["per_page"] == 1
    assert len(data["items"]) == 1
    assert data["pages"] == 2


def test_findings_severity_filter(client):
    response = client.get("/api/findings?severity=HIGH")

    assert response.status_code == 200
    data = response.get_json()

    assert data["total"] == 1
    assert data["items"][0]["severity"] == "HIGH"


def test_findings_invalid_pagination(client):
    response = client.get("/api/findings?page=invalid")

    assert response.status_code == 400


def test_update_status_and_history(client):
    response = client.patch(
        "/api/findings/1/status",
        json={"status": "FIXED", "comment": "Verified in test"},
    )

    assert response.status_code == 200
    assert response.get_json()["old_status"] == "OPEN"
    assert response.get_json()["status"] == "FIXED"

    history = client.get("/api/findings/1/history")

    assert history.status_code == 200
    entries = history.get_json()
    assert len(entries) == 1
    assert entries[0]["new_status"] == "FIXED"
    assert entries[0]["comment"] == "Verified in test"


def test_update_invalid_status(client):
    response = client.patch(
        "/api/findings/1/status",
        json={"status": "INVALID"},
    )

    assert response.status_code == 400


def test_update_missing_finding(client):
    response = client.patch(
        "/api/findings/999/status",
        json={"status": "FIXED"},
    )

    assert response.status_code == 404


def test_findings_csv_export(client):
    response = client.get("/api/findings/export")

    assert response.status_code == 200
    assert "text/csv" in response.content_type

    content = response.data.decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(content)))

    assert len(rows) == 2
    assert "finding_id" in rows[0]


def test_summary_mttr_calculation(client):
    with dashboard.get_db() as con:
        finding = con.execute(
            """
            SELECT id
            FROM findings
            WHERE finding_id = 'TEST-001'
            """
        ).fetchone()

        finding_id = finding["id"]

        con.execute(
            """
            UPDATE findings
            SET first_seen = '2026-12-10',
                status = 'FIXED'
            WHERE id = ?
            """,
            (finding_id,),
        )

        con.execute(
            """
            INSERT INTO finding_events
                (finding_id, old_status, new_status, changed_at)
            VALUES (?, 'OPEN', 'FIXED', '2026-12-13T10:00:00Z')
            """,
            (finding_id,),
        )

    response = client.get("/api/summary")

    assert response.status_code == 200
    data = response.get_json()
    assert data["mttr_days"] == 3.42


def test_summary_false_positive_rate(client):
    with dashboard.get_db() as con:
        con.execute(
            """
            UPDATE findings
            SET status = 'FALSE POSITIVE'
            WHERE finding_id = 'TEST-001'
            """
        )

    response = client.get("/api/summary")

    assert response.status_code == 200
    data = response.get_json()

    assert data["false_positive_count"] == 1
    assert data["false_positive_rate"] == 50.0


@pytest.mark.parametrize("endpoint", ["/", "/missing-security-test"])
def test_security_headers(client, endpoint):
    response = client.get(endpoint)

    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    assert response.headers["Permissions-Policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )
    assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"
