from typing import Literal, Optional
from pydantic import BaseModel, Field


class TerraformFileInput(BaseModel):
    path: str = Field(..., min_length=1, max_length=256)
    content: str = Field(..., max_length=1_000_000)


class ScanRequest(BaseModel):
    project_name: str = Field(..., min_length=1, max_length=120)
    provider: Literal["aws"] = "aws"
    format: Literal["terraform"] = "terraform"
    files: list[TerraformFileInput] = Field(..., min_length=1, max_length=50)


class FailedCheckOut(BaseModel):
    checkId: str
    checkName: str
    resourceType: str
    resourceId: str
    filePath: str
    startLine: Optional[int] = None
    endLine: Optional[int] = None
    severity: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]] = None
    severitySource: Literal["scanner", "policy"]
    scanStatus: Literal["FAILED"] = "FAILED"
    guideline: Optional[str] = None
    evidenceSnippet: Optional[str] = None


class PassedCheckOut(BaseModel):
    checkId: str
    checkName: str
    resourceType: str
    resourceId: str
    filePath: str
    startLine: Optional[int] = None
    endLine: Optional[int] = None
    scanStatus: Literal["PASSED"] = "PASSED"


class ScannerIssueOut(BaseModel):
    filePath: str
    issueType: Literal["PARSING_ERROR", "UNSUPPORTED_RESOURCE", "MISSING_EVIDENCE"]
    resourceType: Optional[str] = None
    message: str


class ScanSummaryOut(BaseModel):
    filesScanned: int
    passedCount: int
    failedCount: int
    parsingErrorCount: int
    unsupportedResourceCount: int


class ScanResponse(BaseModel):
    scanner: Literal["checkov"] = "checkov"
    scannerVersion: str
    provider: Literal["aws"] = "aws"
    format: Literal["terraform"] = "terraform"
    scanStatus: Literal["completed", "completed_with_errors", "failed"]
    summary: ScanSummaryOut
    failedChecks: list[FailedCheckOut]
    passedChecks: list[PassedCheckOut]
    parsingErrors: list[ScannerIssueOut]
    unsupportedResources: list[ScannerIssueOut]


class HealthResponse(BaseModel):
    status: Literal["ok"]
    engine: Literal["checkov"]
    version: str
