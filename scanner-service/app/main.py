from functools import lru_cache
import hmac
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException

from .models import (
    FailedCheckOut,
    HealthResponse,
    PassedCheckOut,
    ScanRequest,
    ScanResponse,
    ScanSummaryOut,
    ScannerIssueOut,
)

app = FastAPI(
    title="CloudGuard IaC Checkov Scanner",
    version="1.0.0",
    description="Deterministic Checkov scanning service for AWS Terraform configurations.",
)

ALLOWED_EXTENSIONS = (".tf", ".tf.json")
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "45"))


def is_production_mode() -> bool:
    for env_var in ("NODE_ENV", "ENVIRONMENT", "APP_ENV"):
        val = os.getenv(env_var, "").strip().lower()
        if val == "production":
            return True
        if val in ("development", "test"):
            return False
    k_service = os.getenv("K_SERVICE", "").strip()
    return bool(k_service) and not k_service.startswith("ais-dev-")


def verify_scanner_token(authorization: Optional[str] = Header(default=None)) -> None:
    expected_token = os.getenv("SCANNER_API_TOKEN", "").strip()
    if not expected_token:
        if is_production_mode():
            raise HTTPException(
                status_code=503,
                detail="Scanner authentication is required in production, but SCANNER_API_TOKEN is not configured.",
            )
        return

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid scanner authorization token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    provided_token = authorization[len("Bearer "):].strip()
    if not provided_token or not hmac.compare_digest(provided_token, expected_token):
        raise HTTPException(
            status_code=401,
            detail="Invalid scanner authorization token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

# Fallback policy severities used only when Checkov metadata omits severity
POLICY_SEVERITY_MAP: dict[str, str] = {
    "CKV_AWS_1": "CRITICAL",
    "CKV_AWS_62": "CRITICAL",
    "CKV2_AWS_40": "CRITICAL",
    "CKV_AWS_63": "HIGH",
    "CKV_AWS_49": "HIGH",
    "CKV_AWS_24": "CRITICAL",
    "CKV_AWS_25": "CRITICAL",
    "CKV_AWS_260": "HIGH",
    "CKV_AWS_277": "HIGH",
    "CKV_AWS_382": "MEDIUM",
    "CKV2_AWS_6": "HIGH",
    "CKV_AWS_20": "CRITICAL",
    "CKV_AWS_19": "HIGH",
    "CKV_AWS_145": "MEDIUM",
    "CKV_AWS_18": "MEDIUM",
    "CKV_AWS_21": "MEDIUM",
    "CKV_AWS_53": "HIGH",
    "CKV_AWS_54": "HIGH",
    "CKV_AWS_55": "HIGH",
    "CKV_AWS_56": "HIGH",
    "CKV_AWS_17": "CRITICAL",
    "CKV_AWS_16": "HIGH",
    "CKV_AWS_3": "MEDIUM",
    "CKV_AWS_40": "MEDIUM",
    "CKV_AWS_158": "MEDIUM",
    "CKV_AWS_23": "LOW",
    "CKV_AWS_286": "HIGH",
    "CKV_AWS_287": "HIGH",
    "CKV_AWS_355": "HIGH",
    "CKV_AWS_290": "HIGH",
    "CKV_AWS_288": "HIGH",
    "CKV_AWS_289": "HIGH",
}


def resolve_checkov_binary() -> Optional[str]:
    sibling = Path(sys.executable).parent / "checkov"
    if sibling.exists() and os.access(sibling, os.X_OK):
        return str(sibling)
    found = shutil.which("checkov")
    return found


@lru_cache(maxsize=1)
def get_checkov_version() -> str:
    checkov_bin = resolve_checkov_binary()
    if not checkov_bin:
        return "unavailable"
    try:
        return importlib.metadata.version("checkov")
    except importlib.metadata.PackageNotFoundError:
        pass
    try:
        proc = subprocess.run(
            [checkov_bin, "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        version = (proc.stdout or "").strip().splitlines()[0] if proc.stdout else "unknown"
        return version or "unknown"
    except Exception:
        return "unavailable"


def safe_resolve_relative_path(base_dir: Path, raw_path: str) -> Path:
    cleaned = raw_path.replace("\\", "/").lstrip("/")
    if not cleaned or "\x00" in cleaned:
        raise ValueError(f"Invalid file path: {raw_path}")

    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Path traversal or relative segment rejected: {raw_path}")

    lowered = cleaned.lower()
    if not any(lowered.endswith(ext) for ext in ALLOWED_EXTENSIONS):
        raise ValueError(f"Unsupported file extension for Terraform scanner: {raw_path}")

    candidate = (base_dir / Path(*parts)).resolve()
    base_resolved = base_dir.resolve()
    if not candidate.is_relative_to(base_resolved) or candidate == base_resolved:
        raise ValueError(f"Resolved path escapes sandbox directory: {raw_path}")

    return candidate


def _extract_resource_type(resource_id: str) -> str:
    if not resource_id:
        return "unknown"
    return resource_id.split(".")[0]


def _extract_evidence_snippet(file_path: Path, start_line: Optional[int], end_line: Optional[int]) -> Optional[str]:
    if not file_path.exists() or start_line is None:
        return None
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        s_idx = max(0, start_line - 1)
        e_idx = min(len(lines), end_line if end_line and end_line >= start_line else start_line + 10)
        snippet_lines = [f"{i + 1}: {lines[i]}" for i in range(s_idx, e_idx)]
        return "\n".join(snippet_lines) if snippet_lines else None
    except Exception:
        return None


def _normalize_severity(raw_severity: Any, check_id: str) -> tuple[Optional[str], str]:
    if isinstance(raw_severity, str):
        upper = raw_severity.strip().upper()
        if upper in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            return upper, "scanner"
    policy_sev = POLICY_SEVERITY_MAP.get(check_id.upper())
    if policy_sev:
        return policy_sev, "policy"
    return None, "policy"


def _detect_unsupported_non_aws_resources(file_path: Path, rel_path: str) -> list[ScannerIssueOut]:
    issues: list[ScannerIssueOut] = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        matches = re.findall(r'resource\s+"([a-zA-Z0-9_]+)"\s+"[a-zA-Z0-9_-]+"', content)
        for res_type in matches:
            if not res_type.startswith("aws_"):
                issues.append(
                    ScannerIssueOut(
                        filePath=rel_path,
                        issueType="UNSUPPORTED_RESOURCE",
                        resourceType=res_type,
                        message=f"Resource '{res_type}' is outside AWS Terraform v1 scope; missing rule coverage is not treated as a pass.",
                    )
                )
    except Exception:
        pass
    return issues


def parse_checkov_output(
    raw_output: str,
    base_dir: Path,
    written_files: dict[str, Path],
    scanner_version: str,
) -> ScanResponse:
    if not raw_output.strip():
        raise ValueError("Checkov returned empty output")

    parsed = json.loads(raw_output)
    reports = parsed if isinstance(parsed, list) else [parsed]

    failed_checks: list[FailedCheckOut] = []
    passed_checks: list[PassedCheckOut] = []
    parsing_errors: list[ScannerIssueOut] = []
    unsupported_resources: list[ScannerIssueOut] = []

    for rel_path, disk_path in written_files.items():
        unsupported_resources.extend(_detect_unsupported_non_aws_resources(disk_path, rel_path))

    for report in reports:
        if not isinstance(report, dict):
            continue
        results = report.get("results") or {}

        for err_item in results.get("parsing_errors") or []:
            if isinstance(err_item, dict):
                rel = str(err_item.get("file_path") or err_item.get("file") or "unknown").lstrip("/")
            else:
                rel = str(err_item).lstrip("/")
            parsing_errors.append(
                ScannerIssueOut(
                    filePath=rel,
                    issueType="PARSING_ERROR",
                    message="Terraform HCL/JSON parsing failed; missing scanner evidence is not treated as a pass.",
                )
            )

        for item in results.get("failed_checks") or []:
            check_id = str(item.get("check_id") or "UNKNOWN")
            file_rel = str(item.get("file_path") or "").lstrip("/")
            line_range = item.get("file_line_range") or []
            start_line = int(line_range[0]) if len(line_range) >= 1 and isinstance(line_range[0], int) else None
            end_line = int(line_range[1]) if len(line_range) >= 2 and isinstance(line_range[1], int) else None
            resource_id = str(item.get("resource") or "unknown")
            severity, severity_source = _normalize_severity(item.get("severity"), check_id)

            disk_file = (base_dir / file_rel).resolve() if file_rel else None
            snippet = (
                _extract_evidence_snippet(disk_file, start_line, end_line)
                if disk_file and disk_file.is_relative_to(base_dir.resolve())
                else None
            )

            failed_checks.append(
                FailedCheckOut(
                    checkId=check_id,
                    checkName=str(item.get("check_name") or check_id),
                    resourceType=_extract_resource_type(resource_id),
                    resourceId=resource_id,
                    filePath=file_rel or "unknown",
                    startLine=start_line,
                    endLine=end_line,
                    severity=severity,  # type: ignore[arg-type]
                    severitySource=severity_source,  # type: ignore[arg-type]
                    guideline=item.get("guideline"),
                    evidenceSnippet=snippet,
                )
            )

        for item in results.get("passed_checks") or []:
            check_id = str(item.get("check_id") or "UNKNOWN")
            file_rel = str(item.get("file_path") or "").lstrip("/")
            line_range = item.get("file_line_range") or []
            start_line = int(line_range[0]) if len(line_range) >= 1 and isinstance(line_range[0], int) else None
            end_line = int(line_range[1]) if len(line_range) >= 2 and isinstance(line_range[1], int) else None
            resource_id = str(item.get("resource") or "unknown")

            passed_checks.append(
                PassedCheckOut(
                    checkId=check_id,
                    checkName=str(item.get("check_name") or check_id),
                    resourceType=_extract_resource_type(resource_id),
                    resourceId=resource_id,
                    filePath=file_rel or "unknown",
                    startLine=start_line,
                    endLine=end_line,
                )
            )

    scan_status = "completed"
    if parsing_errors and not failed_checks and not passed_checks:
        scan_status = "failed"
    elif parsing_errors or unsupported_resources:
        scan_status = "completed_with_errors"

    return ScanResponse(
        scannerVersion=scanner_version,
        scanStatus=scan_status,  # type: ignore[arg-type]
        summary=ScanSummaryOut(
            filesScanned=len(written_files),
            passedCount=len(passed_checks),
            failedCount=len(failed_checks),
            parsingErrorCount=len(parsing_errors),
            unsupportedResourceCount=len(unsupported_resources),
        ),
        failedChecks=failed_checks,
        passedChecks=passed_checks,
        parsingErrors=parsing_errors,
        unsupportedResources=unsupported_resources,
    )


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    version = get_checkov_version()
    if version == "unavailable":
        raise HTTPException(status_code=503, detail="Checkov engine is not available")
    return HealthResponse(status="ok", engine="checkov", version=version)


@app.post("/scan", response_model=ScanResponse, dependencies=[Depends(verify_scanner_token)])
def run_scan(request: ScanRequest) -> ScanResponse:
    checkov_bin = resolve_checkov_binary()
    scanner_version = get_checkov_version()
    if not checkov_bin or scanner_version == "unavailable":
        raise HTTPException(status_code=503, detail="Checkov engine is not available")

    with tempfile.TemporaryDirectory(prefix="cloudguard_scan_") as tmp_str:
        base_dir = Path(tmp_str)
        written_files: dict[str, Path] = {}

        for tf_file in request.files:
            try:
                target = safe_resolve_relative_path(base_dir, tf_file.path)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(tf_file.content, encoding="utf-8")
            written_files[target.relative_to(base_dir.resolve()).as_posix()] = target

        try:
            proc = subprocess.run(
                [
                    checkov_bin,
                    "-d",
                    str(base_dir),
                    "--framework",
                    "terraform",
                    "--output",
                    "json",
                ],
                shell=False,
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise HTTPException(status_code=504, detail="Scanner execution timed out") from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Scanner execution error: {exc}") from exc

        # Checkov returns 0 (all pass) or 1 (findings detected)
        if proc.returncode not in (0, 1) and not proc.stdout.strip():
            raise HTTPException(
                status_code=500,
                detail=f"Checkov exited with code {proc.returncode}: {proc.stderr[:400]}",
            )

        try:
            return parse_checkov_output(proc.stdout, base_dir, written_files, scanner_version)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to parse Checkov output: {exc}",
            ) from exc
