export type CloudProvider = 'aws';
export type IaCFormat = 'terraform';
export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type SeveritySource = 'scanner' | 'policy';
export type WorkflowStatus = 'Open' | 'In Progress' | 'Accepted Risk' | 'Resolved';
export type CisBenchmarkVersion = 'v1.5.0' | 'v3.0.0';
export type CisVerificationStatus = 'verified' | 'needs_review' | 'unmapped';

export interface CisMappingEntry {
  framework: 'CIS AWS Foundations Benchmark';
  version: CisBenchmarkVersion;
  checkId: string;
  controlId: string;
  controlTitle: string;
  sourceUrl: string;
  verificationStatus: 'verified' | 'needs_review';
  notes?: string;
}

export interface CisResolution {
  mapped: boolean;
  framework: string;
  version: CisBenchmarkVersion;
  controlId: string | null;
  controlTitle: string | null;
  sourceUrl: string | null;
  verificationStatus: CisVerificationStatus;
  displayLabel: string;
}

export interface ScannerFailedCheck {
  checkId: string;
  checkName: string;
  resourceType: string;
  resourceId: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  severity: SeverityLevel | null;
  severitySource: SeveritySource;
  scanStatus: 'FAILED';
  guideline: string | null;
  evidenceSnippet: string | null;
}

export interface ScannerPassedCheck {
  checkId: string;
  checkName: string;
  resourceType: string;
  resourceId: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  scanStatus: 'PASSED';
}

export interface ScannerIssue {
  filePath: string;
  issueType: 'PARSING_ERROR' | 'UNSUPPORTED_RESOURCE' | 'MISSING_EVIDENCE';
  resourceType?: string | null;
  message: string;
}

export interface ScannerResponse {
  scanner: 'checkov';
  scannerVersion: string;
  provider: CloudProvider;
  format: IaCFormat;
  scanStatus: 'completed' | 'completed_with_errors' | 'failed';
  summary: {
    filesScanned: number;
    passedCount: number;
    failedCount: number;
    parsingErrorCount: number;
    unsupportedResourceCount: number;
  };
  failedChecks: ScannerFailedCheck[];
  passedChecks: ScannerPassedCheck[];
  parsingErrors: ScannerIssue[];
  unsupportedResources: ScannerIssue[];
}

export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScanRecord {
  id: string;
  projectName: string;
  provider: CloudProvider;
  format: IaCFormat;
  cisBenchmarkVersion: CisBenchmarkVersion;
  scannerVersion: string;
  scanStatus: 'completed' | 'completed_with_errors' | 'failed';
  fileCount: number;
  passedCount: number;
  failedCount: number;
  parsingErrorCount: number;
  unsupportedCount: number;
  cisMappedCount: number;
  severitySummary: SeveritySummary;
  isDemo: boolean;
  createdAt: string;
}

export interface FindingRecord {
  id: string;
  scanId: string;
  projectName?: string;
  checkId: string;
  checkName: string;
  resourceType: string;
  resourceId: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  severity: SeverityLevel;
  severitySource: SeveritySource;
  scanStatus: 'FAILED';
  remediationGuidance: string | null;
  evidenceSnippet?: string | null;
  cisControlId: string | null;
  cisControlTitle: string | null;
  cisSourceUrl: string | null;
  cisVerificationStatus: CisVerificationStatus;
  cisVersion: CisBenchmarkVersion;
  workflowStatus: WorkflowStatus;
  remediationNotes: string;
  updatedAt: string;
  createdAt: string;
}

export interface PassedCheckRecord {
  id: string;
  scanId: string;
  checkId: string;
  checkName: string;
  resourceType: string;
  resourceId: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
}

export interface ScanIssueRecord {
  id: string;
  scanId: string;
  filePath: string;
  issueType: 'PARSING_ERROR' | 'UNSUPPORTED_RESOURCE' | 'MISSING_EVIDENCE';
  resourceType: string | null;
  message: string;
}

export interface ScanDetailResponse {
  scan: ScanRecord;
  findings: FindingRecord[];
  passedChecks: PassedCheckRecord[];
  issues: ScanIssueRecord[];
}

export interface AiAnalysisResult {
  summary: string;
  securityImpact: string;
  attackScenario: string;
  remediationSteps: string[];
  saferTerraformCode: string;
  whySafer: string;
  tradeoffsAndConsiderations: string[];
  analyzedAt: string;
  model: string;
}

export interface RedactionPreview {
  redactedSnippet: string;
  redactionCount: number;
  redactedTypes: string[];
}

export type ScannerHealthState =
  | 'not_configured'
  | 'unreachable'
  | 'auth_failed'
  | 'healthy';

export interface HealthResponse {
  backend: 'ok';
  scanner: {
    status: 'online' | 'offline';
    healthState: ScannerHealthState;
    urlConfigured: boolean;
    authConfigured: boolean;
    scannerUrlLabel: string;
    version: string | null;
    error: string | null;
  };
  ai: {
    configured: boolean;
    model: string;
  };
  storage: {
    type: 'sqlite';
    storesSourceCodeByDefault: false;
  };
}

export interface ScanTrendPoint {
  date: string;
  scans: number;
  successfulScans: number;
  failedScans: number;
  findings: number;
  passedChecks: number;
}

export interface DashboardMetrics {
  cisBenchmarkVersion: CisBenchmarkVersion;
  totalScans: number;
  successfulScans: number;
  failedScans: number;
  realScanCount: number;
  demoScanCount: number;
  totalFilesScanned: number;
  totalFindings: number;
  passedChecks: number;
  failedChecks: number;
  parsingErrors: number;
  unsupportedResources: number;
  cisMappedFindings: number;
  cisVerifiedFindings: number;
  severityDistribution: SeveritySummary;
  remediationStatus: Record<WorkflowStatus, number>;
  recentScans: ScanRecord[];
  scanTrends: ScanTrendPoint[];
}

export interface ScanComparisonResponse {
  baseScan: ScanRecord;
  targetScan: ScanRecord;
  addedFindings: FindingRecord[];
  resolvedFindings: FindingRecord[];
  persistentFindings: FindingRecord[];
}

export interface SessionStatusResponse {
  authenticated: boolean;
  ownerKind: 'guest';
  expiresAt: string;
}

export interface AdminAggregateStats {
  totalSessions: number;
  totalScans: number;
  successfulScans: number;
  failedScans: number;
  legacyUnownedScans: number;
  totalFindings: number;
  severityDistribution: SeveritySummary;
  generatedAt: string;
}
