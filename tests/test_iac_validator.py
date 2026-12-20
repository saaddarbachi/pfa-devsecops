import yaml

from security.collector.iac_validator import validate_compose


def secure_compose():
    return {
        "services": {
            "web": {
                "image": "example/app@sha256:" + "a" * 64,
                "user": "10001:10001",
                "security_opt": ["no-new-privileges:true"],
                "cap_drop": ["ALL"],
                "read_only": True,
                "volumes": ["vanta-data:/data"],
                "ports": ["127.0.0.1:8080:5000"],
                "healthcheck": {
                    "test": ["CMD", "python", "-c", "print('healthy')"]
                },
                "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m"],
            }
        }
    }


def write_compose(tmp_path, config):
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(
        yaml.safe_dump(config),
        encoding="utf-8",
    )
    return compose_file


def test_secure_compose_passes_all_checks(tmp_path):
    compose_file = write_compose(tmp_path, secure_compose())

    report = validate_compose(compose_file)

    assert report["status"] == "PASS"
    assert report["summary"]["total"] == 9
    assert report["summary"]["passed"] == 9
    assert report["summary"]["failed"] == 0


def test_insecure_compose_fails_security_checks(tmp_path):
    config = secure_compose()
    service = config["services"]["web"]

    service["image"] = "example/app:latest"
    service["user"] = "0:0"
    service["security_opt"] = []
    service["cap_drop"] = []
    service["read_only"] = False
    service["volumes"] = []
    service["ports"] = ["8080:5000"]
    service.pop("healthcheck")
    service["tmpfs"] = ["/tmp:rw"]

    compose_file = write_compose(tmp_path, config)

    report = validate_compose(compose_file)

    assert report["status"] == "FAIL"
    assert report["summary"]["failed"] > 0


def test_empty_services_fail(tmp_path):
    compose_file = write_compose(tmp_path, {"services": {}})

    report = validate_compose(compose_file)

    assert report["status"] == "FAIL"
    assert report["error"] == "No valid services found."


def test_invalid_yaml_returns_error(tmp_path):
    compose_file = tmp_path / "invalid.yml"
    compose_file.write_text("services:\n  web: [invalid", encoding="utf-8")

    report = validate_compose(compose_file)

    assert report["status"] == "ERROR"
    assert report["checks"] == []


def test_multiple_services_are_checked(tmp_path):
    config = secure_compose()
    config["services"]["worker"] = secure_compose()["services"]["web"].copy()

    compose_file = write_compose(tmp_path, config)

    report = validate_compose(compose_file)

    assert report["status"] == "PASS"
    assert report["summary"]["total"] == 18
    assert report["summary"]["passed"] == 18
