import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.main import app, parse_checkov_output, safe_resolve_relative_path

client = TestClient(app)


def test_safe_resolve_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        safe_resolve_relative_path(tmp_path, "../../etc/passwd.tf")

    with pytest.raises(ValueError):
        safe_resolve_relative_path(tmp_path, "script.sh")

    resolved = safe_resolve_relative_path(tmp_path, "modules/vpc/main.tf")
    assert resolved.is_relative_to(tmp_path.resolve())


def test_parsing_errors_never_counted_as_passed(tmp_path: Path) -> None:
    broken = tmp_path / "broken.tf"
    broken.write_text('resource "aws_s3_bucket" {', encoding="utf-8")

    fake_checkov_json = json.dumps(
        {
            "results": {
                "passed_checks": [],
                "failed_checks": [],
                "parsing_errors": ["/broken.tf"],
            }
        }
    )

    res = parse_checkov_output(
        fake_checkov_json,
        tmp_path,
        {"broken.tf": broken},
        "3.2.345",
    )
    assert res.scanStatus == "failed"
    assert res.summary.passedCount == 0
    assert res.summary.parsingErrorCount == 1
    assert res.parsingErrors[0].issueType == "PARSING_ERROR"


def test_unsupported_non_aws_resource_flagged(tmp_path: Path) -> None:
    gcp_tf = tmp_path / "gcp.tf"
    gcp_tf.write_text('resource "google_storage_bucket" "b" {\n name = "x"\n}\n', encoding="utf-8")

    fake_checkov_json = json.dumps(
        {
            "results": {
                "passed_checks": [],
                "failed_checks": [],
                "parsing_errors": [],
            }
        }
    )

    res = parse_checkov_output(
        fake_checkov_json,
        tmp_path,
        {"gcp.tf": gcp_tf},
        "3.2.345",
    )
    assert res.scanStatus == "completed_with_errors"
    assert res.summary.unsupportedResourceCount == 1
    assert res.summary.passedCount == 0


def test_health_endpoint_live() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["engine"] == "checkov"
    assert body["version"] != "unavailable"


def test_real_checkov_scan_insecure_vs_secure() -> None:
    root = Path(__file__).resolve().parents[2]
    insecure_tf = (root / "fixtures" / "insecure-aws" / "main.tf").read_text(encoding="utf-8")
    secure_tf = (root / "fixtures" / "secure-aws" / "main.tf").read_text(encoding="utf-8")

    res_insecure = client.post(
        "/scan",
        json={
            "project_name": "pytest-insecure",
            "provider": "aws",
            "format": "terraform",
            "files": [{"path": "main.tf", "content": insecure_tf}],
        },
    )
    assert res_insecure.status_code == 200
    insecure_data = res_insecure.json()
    failed_ids = {c["checkId"] for c in insecure_data["failedChecks"]}
    assert "CKV_AWS_24" in failed_ids
    assert "CKV_AWS_25" in failed_ids
    assert "CKV2_AWS_6" in failed_ids
    assert "CKV_AWS_145" in failed_ids
    assert "CKV_AWS_17" in failed_ids
    assert "CKV_AWS_16" in failed_ids
    assert "CKV_AWS_3" in failed_ids
    assert "CKV_AWS_62" in failed_ids
    assert "CKV2_AWS_40" in failed_ids
    assert "CKV_AWS_158" in failed_ids
    assert insecure_data["summary"]["failedCount"] >= 7

    res_secure = client.post(
        "/scan",
        json={
            "project_name": "pytest-secure",
            "provider": "aws",
            "format": "terraform",
            "files": [{"path": "main.tf", "content": secure_tf}],
        },
    )
    assert res_secure.status_code == 200
    secure_data = res_secure.json()
    assert secure_data["summary"]["passedCount"] >= 5
    secure_failed_ids = {c["checkId"] for c in secure_data["failedChecks"]}
    assert "CKV_AWS_24" not in secure_failed_ids
    assert "CKV_AWS_17" not in secure_failed_ids
    assert "CKV_AWS_62" not in secure_failed_ids


def test_optional_bearer_token_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    test_token = "cloudguard-unit-test-token-value"
    monkeypatch.setenv("SCANNER_API_TOKEN", test_token)

    scan_payload = {
        "project_name": "auth-test",
        "provider": "aws",
        "format": "terraform",
        "files": [{"path": "main.tf", "content": 'resource "aws_s3_bucket" "b" {}'}],
    }

    # Health endpoint remains usable for Cloud Run / uptime monitoring without exposing credentials
    public_health = client.get("/health")
    assert public_health.status_code == 200
    assert public_health.json()["engine"] == "checkov"

    # Missing header on POST /scan -> 401
    unauth_scan = client.post("/scan", json=scan_payload)
    assert unauth_scan.status_code == 401

    # Wrong token on POST /scan -> 401
    wrong_scan = client.post(
        "/scan",
        headers={"Authorization": "Bearer wrong-token"},
        json=scan_payload,
    )
    assert wrong_scan.status_code == 401

    # Correct token on POST /scan -> 200
    valid_scan = client.post(
        "/scan",
        headers={"Authorization": f"Bearer {test_token}"},
        json=scan_payload,
    )
    assert valid_scan.status_code == 200
    assert valid_scan.json()["scanner"] == "checkov"

    # Production without SCANNER_API_TOKEN must fail safely on POST /scan with 503
    monkeypatch.delenv("SCANNER_API_TOKEN", raising=False)
    monkeypatch.setenv("NODE_ENV", "production")
    monkeypatch.setenv("K_SERVICE", "cloudguard-scanner")
    prod_missing_token = client.post("/scan", json=scan_payload)
    assert prod_missing_token.status_code == 503

    # Development without SCANNER_API_TOKEN allows optional auth
    monkeypatch.setenv("NODE_ENV", "development")
    monkeypatch.setenv("K_SERVICE", "ais-dev-preview")
    dev_optional_token = client.post("/scan", json=scan_payload)
    assert dev_optional_token.status_code == 200
