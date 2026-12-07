import Database from 'better-sqlite3';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AdminAggregateStats,
  CisBenchmarkVersion,
  DashboardMetrics,
  FindingRecord,
  PassedCheckRecord,
  ScanComparisonResponse,
  ScanDetailResponse,
  ScanIssueRecord,
  ScanRecord,
  ScanTrendPoint,
  SeverityLevel,
  WorkflowStatus,
} from '../shared/types.ts';

function hasColumn(db: Database.Database, tableName: string, columnName: string): boolean {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{ name: string }>;
  return columns.some((c) => c.name === columnName);
}

export function runDatabaseMigrations(db: Database.Database): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set(
    (
      db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>
    ).map((r) => r.version)
  );

  if (!applied.has(1)) {
    const tx = db.transaction(() => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS sessions (
          id TEXT PRIMARY KEY,
          token_hash TEXT NOT NULL UNIQUE,
          kind TEXT NOT NULL DEFAULT 'guest',
          created_at TEXT NOT NULL,
          last_seen_at TEXT NOT NULL,
          expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
      `);

      // Add ownership columns safely without deleting or reassigning any legacy rows.
      // Legacy rows keep owner_id = NULL and remain completely inaccessible to ordinary users.
      if (!hasColumn(db, 'scans', 'owner_id')) {
        db.exec('ALTER TABLE scans ADD COLUMN owner_id TEXT');
      }
      if (!hasColumn(db, 'findings', 'owner_id')) {
        db.exec('ALTER TABLE findings ADD COLUMN owner_id TEXT');
      }
      if (!hasColumn(db, 'passed_checks', 'owner_id')) {
        db.exec('ALTER TABLE passed_checks ADD COLUMN owner_id TEXT');
      }
      if (!hasColumn(db, 'scan_issues', 'owner_id')) {
        db.exec('ALTER TABLE scan_issues ADD COLUMN owner_id TEXT');
      }

      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_scans_owner_created ON scans(owner_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_owner_created ON findings(owner_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_passed_checks_owner ON passed_checks(owner_id, scan_id);
        CREATE INDEX IF NOT EXISTS idx_scan_issues_owner ON scan_issues(owner_id, scan_id);
      `);

      db.prepare(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
      ).run(1, '001_multi_user_isolation_and_sessions', new Date().toISOString());
    });
    tx();
  }
}

export function createDatabase(dbPath?: string): Database.Database {
  let resolvedPath = dbPath ?? process.env.SQLITE_DB_PATH ?? './data/cloudguard.db';
  let db: Database.Database;
  if (resolvedPath === ':memory:') {
    db = new Database(':memory:');
  } else {
    try {
      fs.mkdirSync(path.dirname(path.resolve(resolvedPath)), { recursive: true });
      db = new Database(resolvedPath);
    } catch {
      resolvedPath = path.join(os.tmpdir(), 'cloudguard.db');
      fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
      db = new Database(resolvedPath);
    }
  }
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      owner_id TEXT,
      project_name TEXT NOT NULL,
      provider TEXT NOT NULL DEFAULT 'aws',
      format TEXT NOT NULL DEFAULT 'terraform',
      cis_benchmark_version TEXT NOT NULL,
      scanner_version TEXT NOT NULL,
      scan_status TEXT NOT NULL,
      file_count INTEGER NOT NULL DEFAULT 0,
      passed_count INTEGER NOT NULL DEFAULT 0,
      failed_count INTEGER NOT NULL DEFAULT 0,
      parsing_error_count INTEGER NOT NULL DEFAULT 0,
      unsupported_count INTEGER NOT NULL DEFAULT 0,
      cis_mapped_count INTEGER NOT NULL DEFAULT 0,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      owner_id TEXT,
      check_id TEXT NOT NULL,
      check_name TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      start_line INTEGER,
      end_line INTEGER,
      severity TEXT NOT NULL,
      severity_source TEXT NOT NULL,
      scan_status TEXT NOT NULL DEFAULT 'FAILED',
      remediation_guidance TEXT,
      cis_control_id TEXT,
      cis_control_title TEXT,
      cis_source_url TEXT,
      cis_verification_status TEXT NOT NULL DEFAULT 'unmapped',
      cis_version TEXT NOT NULL,
      workflow_status TEXT NOT NULL DEFAULT 'Open',
      remediation_notes TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS passed_checks (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      owner_id TEXT,
      check_id TEXT NOT NULL,
      check_name TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      start_line INTEGER,
      end_line INTEGER,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scan_issues (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      owner_id TEXT,
      file_path TEXT NOT NULL,
      issue_type TEXT NOT NULL,
      resource_type TEXT,
      message TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_findings_workflow ON findings(workflow_status);
  `);

  runDatabaseMigrations(db);
  return db;
}

function assertValidOwnerId(ownerId: string): string {
  const trimmed = ownerId.trim();
  if (!trimmed) {
    throw new Error('Ownership identifier is required for data access.');
  }
  return trimmed;
}

function mapScanRow(row: Record<string, unknown>): ScanRecord {
  return {
    id: String(row.id),
    projectName: String(row.project_name),
    provider: 'aws',
    format: 'terraform',
    cisBenchmarkVersion: String(row.cis_benchmark_version) as CisBenchmarkVersion,
    scannerVersion: String(row.scanner_version),
    scanStatus: String(row.scan_status) as ScanRecord['scanStatus'],
    fileCount: Number(row.file_count),
    passedCount: Number(row.passed_count),
    failedCount: Number(row.failed_count),
    parsingErrorCount: Number(row.parsing_error_count),
    unsupportedCount: Number(row.unsupported_count),
    cisMappedCount: Number(row.cis_mapped_count),
    severitySummary: {
      critical: Number(row.critical_count),
      high: Number(row.high_count),
      medium: Number(row.medium_count),
      low: Number(row.low_count),
    },
    isDemo: Number(row.is_demo) === 1,
    createdAt: String(row.created_at),
  };
}

function mapFindingRow(row: Record<string, unknown>): FindingRecord {
  return {
    id: String(row.id),
    scanId: String(row.scan_id),
    projectName: row.project_name ? String(row.project_name) : undefined,
    checkId: String(row.check_id),
    checkName: String(row.check_name),
    resourceType: String(row.resource_type),
    resourceId: String(row.resource_id),
    filePath: String(row.file_path),
    startLine: row.start_line === null || row.start_line === undefined ? null : Number(row.start_line),
    endLine: row.end_line === null || row.end_line === undefined ? null : Number(row.end_line),
    severity: String(row.severity) as SeverityLevel,
    severitySource: String(row.severity_source) as FindingRecord['severitySource'],
    scanStatus: 'FAILED',
    remediationGuidance: row.remediation_guidance ? String(row.remediation_guidance) : null,
    cisControlId: row.cis_control_id ? String(row.cis_control_id) : null,
    cisControlTitle: row.cis_control_title ? String(row.cis_control_title) : null,
    cisSourceUrl: row.cis_source_url ? String(row.cis_source_url) : null,
    cisVerificationStatus: String(row.cis_verification_status) as FindingRecord['cisVerificationStatus'],
    cisVersion: String(row.cis_version) as CisBenchmarkVersion,
    workflowStatus: String(row.workflow_status) as WorkflowStatus,
    remediationNotes: String(row.remediation_notes ?? ''),
    updatedAt: String(row.updated_at),
    createdAt: String(row.created_at),
  };
}

export class ScanRepository {
  private readonly db: Database.Database;
  // Ephemeral in-memory map for active session code snippets (never persisted to SQLite by default)
  private readonly ephemeralSnippets = new Map<string, string>();

  constructor(db: Database.Database) {
    this.db = db;
  }

  getDb(): Database.Database {
    return this.db;
  }

  saveScanResult(params: {
    ownerId: string;
    scan: ScanRecord;
    findings: FindingRecord[];
    passedChecks: PassedCheckRecord[];
    issues: ScanIssueRecord[];
  }): void {
    const ownerId = assertValidOwnerId(params.ownerId);

    const insertScan = this.db.prepare(`
      INSERT INTO scans (
        id, owner_id, project_name, provider, format, cis_benchmark_version, scanner_version,
        scan_status, file_count, passed_count, failed_count, parsing_error_count,
        unsupported_count, cis_mapped_count, critical_count, high_count, medium_count,
        low_count, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertFinding = this.db.prepare(`
      INSERT INTO findings (
        id, scan_id, owner_id, check_id, check_name, resource_type, resource_id, file_path,
        start_line, end_line, severity, severity_source, scan_status, remediation_guidance,
        cis_control_id, cis_control_title, cis_source_url, cis_verification_status,
        cis_version, workflow_status, remediation_notes, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertPassed = this.db.prepare(`
      INSERT INTO passed_checks (
        id, scan_id, owner_id, check_id, check_name, resource_type, resource_id, file_path, start_line, end_line
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertIssue = this.db.prepare(`
      INSERT INTO scan_issues (id, scan_id, owner_id, file_path, issue_type, resource_type, message)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    const tx = this.db.transaction(() => {
      const s = params.scan;
      insertScan.run(
        s.id,
        ownerId,
        s.projectName,
        s.provider,
        s.format,
        s.cisBenchmarkVersion,
        s.scannerVersion,
        s.scanStatus,
        s.fileCount,
        s.passedCount,
        s.failedCount,
        s.parsingErrorCount,
        s.unsupportedCount,
        s.cisMappedCount,
        s.severitySummary.critical,
        s.severitySummary.high,
        s.severitySummary.medium,
        s.severitySummary.low,
        s.isDemo ? 1 : 0,
        s.createdAt
      );

      for (const f of params.findings) {
        insertFinding.run(
          f.id,
          f.scanId,
          ownerId,
          f.checkId,
          f.checkName,
          f.resourceType,
          f.resourceId,
          f.filePath,
          f.startLine,
          f.endLine,
          f.severity,
          f.severitySource,
          f.scanStatus,
          f.remediationGuidance,
          f.cisControlId,
          f.cisControlTitle,
          f.cisSourceUrl,
          f.cisVerificationStatus,
          f.cisVersion,
          f.workflowStatus,
          f.remediationNotes,
          f.updatedAt,
          f.createdAt
        );
        if (f.evidenceSnippet) {
          this.ephemeralSnippets.set(f.id, f.evidenceSnippet);
        }
      }

      for (const p of params.passedChecks) {
        insertPassed.run(
          p.id,
          p.scanId,
          ownerId,
          p.checkId,
          p.checkName,
          p.resourceType,
          p.resourceId,
          p.filePath,
          p.startLine,
          p.endLine
        );
      }

      for (const issue of params.issues) {
        insertIssue.run(
          issue.id,
          issue.scanId,
          ownerId,
          issue.filePath,
          issue.issueType,
          issue.resourceType,
          issue.message
        );
      }
    });

    tx();
  }

  private attachEphemeralSnippet(finding: FindingRecord): FindingRecord {
    return {
      ...finding,
      evidenceSnippet: this.ephemeralSnippets.get(finding.id) ?? null,
    };
  }

  listScans(ownerId: string, limit = 50, offset = 0): ScanRecord[] {
    const validOwner = assertValidOwnerId(ownerId);
    const rows = this.db
      .prepare(
        'SELECT * FROM scans WHERE owner_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?'
      )
      .all(validOwner, limit, offset) as Array<Record<string, unknown>>;
    return rows.map(mapScanRow);
  }

  getScanDetail(ownerId: string, scanId: string): ScanDetailResponse | null {
    const validOwner = assertValidOwnerId(ownerId);
    const scanRow = this.db
      .prepare('SELECT * FROM scans WHERE id = ? AND owner_id = ?')
      .get(scanId, validOwner) as Record<string, unknown> | undefined;
    if (!scanRow) return null;

    const scan = mapScanRow(scanRow);
    const findingRows = this.db
      .prepare(
        'SELECT * FROM findings WHERE scan_id = ? AND owner_id = ? ORDER BY created_at DESC'
      )
      .all(scanId, validOwner) as Array<Record<string, unknown>>;

    const passedRows = this.db
      .prepare('SELECT * FROM passed_checks WHERE scan_id = ? AND owner_id = ?')
      .all(scanId, validOwner) as Array<Record<string, unknown>>;

    const issueRows = this.db
      .prepare('SELECT * FROM scan_issues WHERE scan_id = ? AND owner_id = ?')
      .all(scanId, validOwner) as Array<Record<string, unknown>>;

    return {
      scan,
      findings: findingRows.map((r) =>
        this.attachEphemeralSnippet({ ...mapFindingRow(r), projectName: scan.projectName })
      ),
      passedChecks: passedRows.map((r) => ({
        id: String(r.id),
        scanId: String(r.scan_id),
        checkId: String(r.check_id),
        checkName: String(r.check_name),
        resourceType: String(r.resource_type),
        resourceId: String(r.resource_id),
        filePath: String(r.file_path),
        startLine: r.start_line === null || r.start_line === undefined ? null : Number(r.start_line),
        endLine: r.end_line === null || r.end_line === undefined ? null : Number(r.end_line),
      })),
      issues: issueRows.map((r) => ({
        id: String(r.id),
        scanId: String(r.scan_id),
        filePath: String(r.file_path),
        issueType: String(r.issue_type) as ScanIssueRecord['issueType'],
        resourceType: r.resource_type ? String(r.resource_type) : null,
        message: String(r.message),
      })),
    };
  }

  listFindings(
    ownerId: string,
    filters?: {
      scanId?: string;
      severity?: string;
      status?: string;
      search?: string;
    }
  ): FindingRecord[] {
    const validOwner = assertValidOwnerId(ownerId);
    const clauses: string[] = ['f.owner_id = ?', 's.owner_id = ?'];
    const args: unknown[] = [validOwner, validOwner];

    if (filters?.scanId) {
      clauses.push('f.scan_id = ?');
      args.push(filters.scanId);
    }
    if (filters?.severity && filters.severity !== 'ALL') {
      clauses.push('f.severity = ?');
      args.push(filters.severity);
    }
    if (filters?.status && filters.status !== 'ALL') {
      clauses.push('f.workflow_status = ?');
      args.push(filters.status);
    }
    if (filters?.search && filters.search.trim()) {
      clauses.push('(f.check_id LIKE ? OR f.check_name LIKE ? OR f.resource_id LIKE ? OR f.file_path LIKE ?)');
      const pattern = `%${filters.search.trim()}%`;
      args.push(pattern, pattern, pattern, pattern);
    }

    const whereSql = `WHERE ${clauses.join(' AND ')}`;
    const rows = this.db
      .prepare(
        `SELECT f.*, s.project_name
         FROM findings f
         JOIN scans s ON s.id = f.scan_id
         ${whereSql}
         ORDER BY f.created_at DESC`
      )
      .all(...args) as Array<Record<string, unknown>>;

    return rows.map((r) => this.attachEphemeralSnippet(mapFindingRow(r)));
  }

  getFindingById(ownerId: string, findingId: string): FindingRecord | null {
    const validOwner = assertValidOwnerId(ownerId);
    const row = this.db
      .prepare(
        `SELECT f.*, s.project_name
         FROM findings f
         JOIN scans s ON s.id = f.scan_id
         WHERE f.id = ? AND f.owner_id = ? AND s.owner_id = ?`
      )
      .get(findingId, validOwner, validOwner) as Record<string, unknown> | undefined;

    if (!row) return null;
    return this.attachEphemeralSnippet(mapFindingRow(row));
  }

  updateFindingWorkflow(
    ownerId: string,
    findingId: string,
    workflowStatus: WorkflowStatus,
    remediationNotes: string
  ): FindingRecord | null {
    const validOwner = assertValidOwnerId(ownerId);
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE findings
         SET workflow_status = ?, remediation_notes = ?, updated_at = ?
         WHERE id = ? AND owner_id = ?`
      )
      .run(workflowStatus, remediationNotes, now, findingId, validOwner);

    if (res.changes === 0) return null;
    return this.getFindingById(validOwner, findingId);
  }

  deleteScan(ownerId: string, scanId: string): boolean {
    const validOwner = assertValidOwnerId(ownerId);
    const ownedScan = this.db
      .prepare('SELECT id FROM scans WHERE id = ? AND owner_id = ?')
      .get(scanId, validOwner) as { id: string } | undefined;
    if (!ownedScan) return false;

    const findings = this.db
      .prepare('SELECT id FROM findings WHERE scan_id = ? AND owner_id = ?')
      .all(scanId, validOwner) as Array<{ id: string }>;
    for (const f of findings) {
      this.ephemeralSnippets.delete(f.id);
    }

    const res = this.db
      .prepare('DELETE FROM scans WHERE id = ? AND owner_id = ?')
      .run(scanId, validOwner);
    return res.changes > 0;
  }

  compareScans(
    ownerId: string,
    baseScanId: string,
    targetScanId: string
  ): ScanComparisonResponse | null {
    const validOwner = assertValidOwnerId(ownerId);
    const baseDetail = this.getScanDetail(validOwner, baseScanId);
    const targetDetail = this.getScanDetail(validOwner, targetScanId);
    if (!baseDetail || !targetDetail) return null;

    const fingerprint = (f: FindingRecord) => `${f.checkId}::${f.resourceId}::${f.filePath}`;
    const baseMap = new Map(baseDetail.findings.map((f) => [fingerprint(f), f]));
    const targetMap = new Map(targetDetail.findings.map((f) => [fingerprint(f), f]));

    const addedFindings: FindingRecord[] = [];
    const persistentFindings: FindingRecord[] = [];
    const resolvedFindings: FindingRecord[] = [];

    for (const [key, tf] of targetMap.entries()) {
      if (baseMap.has(key)) {
        persistentFindings.push(tf);
      } else {
        addedFindings.push(tf);
      }
    }

    for (const [key, bf] of baseMap.entries()) {
      if (!targetMap.has(key)) {
        resolvedFindings.push(bf);
      }
    }

    return {
      baseScan: baseDetail.scan,
      targetScan: targetDetail.scan,
      addedFindings,
      resolvedFindings,
      persistentFindings,
    };
  }

  getDashboardMetrics(
    ownerId: string,
    cisVersion: CisBenchmarkVersion = 'v1.5.0'
  ): DashboardMetrics {
    const validOwner = assertValidOwnerId(ownerId);
    const scans = this.listScans(validOwner, 1000, 0);
    const findings = this.listFindings(validOwner);

    const remediationStatus: Record<WorkflowStatus, number> = {
      Open: 0,
      'In Progress': 0,
      'Accepted Risk': 0,
      Resolved: 0,
    };

    const severityDistribution = { critical: 0, high: 0, medium: 0, low: 0 };
    let cisMappedFindings = 0;
    let cisVerifiedFindings = 0;

    for (const f of findings) {
      remediationStatus[f.workflowStatus] = (remediationStatus[f.workflowStatus] ?? 0) + 1;
      if (f.severity === 'CRITICAL') severityDistribution.critical += 1;
      else if (f.severity === 'HIGH') severityDistribution.high += 1;
      else if (f.severity === 'MEDIUM') severityDistribution.medium += 1;
      else if (f.severity === 'LOW') severityDistribution.low += 1;

      if (f.cisControlId) cisMappedFindings += 1;
      if (f.cisVerificationStatus === 'verified') cisVerifiedFindings += 1;
    }

    let totalFilesScanned = 0;
    let passedChecks = 0;
    let failedChecks = 0;
    let parsingErrors = 0;
    let unsupportedResources = 0;
    let realScanCount = 0;
    let demoScanCount = 0;
    let successfulScans = 0;
    let failedScans = 0;

    const trendMap = new Map<string, ScanTrendPoint>();

    for (const s of scans) {
      totalFilesScanned += s.fileCount;
      passedChecks += s.passedCount;
      failedChecks += s.failedCount;
      parsingErrors += s.parsingErrorCount;
      unsupportedResources += s.unsupportedCount;
      if (s.isDemo) demoScanCount += 1;
      else realScanCount += 1;

      const isFailedScan = s.scanStatus === 'failed';
      if (isFailedScan) failedScans += 1;
      else successfulScans += 1;

      const dateKey = s.createdAt.slice(0, 10);
      const bucket = trendMap.get(dateKey) ?? {
        date: dateKey,
        scans: 0,
        successfulScans: 0,
        failedScans: 0,
        findings: 0,
        passedChecks: 0,
      };
      bucket.scans += 1;
      if (isFailedScan) bucket.failedScans += 1;
      else bucket.successfulScans += 1;
      bucket.findings += s.failedCount;
      bucket.passedChecks += s.passedCount;
      trendMap.set(dateKey, bucket);
    }

    const scanTrends = Array.from(trendMap.values())
      .sort((a, b) => a.date.localeCompare(b.date))
      .slice(-14);

    return {
      cisBenchmarkVersion: cisVersion,
      totalScans: scans.length,
      successfulScans,
      failedScans,
      realScanCount,
      demoScanCount,
      totalFilesScanned,
      totalFindings: findings.length,
      passedChecks,
      failedChecks,
      parsingErrors,
      unsupportedResources,
      cisMappedFindings,
      cisVerifiedFindings,
      severityDistribution,
      remediationStatus,
      recentScans: scans.slice(0, 8),
      scanTrends,
    };
  }

  getAdminAggregateStats(): AdminAggregateStats {
    const scanTotals = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total_scans,
           COALESCE(SUM(CASE WHEN scan_status != 'failed' THEN 1 ELSE 0 END), 0) AS successful_scans,
           COALESCE(SUM(CASE WHEN scan_status = 'failed' THEN 1 ELSE 0 END), 0) AS failed_scans,
           COALESCE(SUM(CASE WHEN owner_id IS NULL THEN 1 ELSE 0 END), 0) AS legacy_unowned_scans,
           COALESCE(SUM(critical_count), 0) AS critical_count,
           COALESCE(SUM(high_count), 0) AS high_count,
           COALESCE(SUM(medium_count), 0) AS medium_count,
           COALESCE(SUM(low_count), 0) AS low_count
         FROM scans`
      )
      .get() as Record<string, number>;

    const findingRow = this.db
      .prepare('SELECT COUNT(*) AS total_findings FROM findings')
      .get() as { total_findings: number };

    const nowIso = new Date().toISOString();
    const sessionRow = this.db
      .prepare('SELECT COUNT(*) AS total_sessions FROM sessions WHERE expires_at > ?')
      .get(nowIso) as { total_sessions: number };

    return {
      totalSessions: Number(sessionRow?.total_sessions ?? 0),
      totalScans: Number(scanTotals?.total_scans ?? 0),
      successfulScans: Number(scanTotals?.successful_scans ?? 0),
      failedScans: Number(scanTotals?.failed_scans ?? 0),
      legacyUnownedScans: Number(scanTotals?.legacy_unowned_scans ?? 0),
      totalFindings: Number(findingRow?.total_findings ?? 0),
      severityDistribution: {
        critical: Number(scanTotals?.critical_count ?? 0),
        high: Number(scanTotals?.high_count ?? 0),
        medium: Number(scanTotals?.medium_count ?? 0),
        low: Number(scanTotals?.low_count ?? 0),
      },
      generatedAt: nowIso,
    };
  }
}
