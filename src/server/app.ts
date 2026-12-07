import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import multer from 'multer';
import path from 'node:path';
import { z } from 'zod';
import {
  CIS_BENCHMARK_VERSIONS,
  CIS_MAPPING_CATALOGUE,
  resolveCisMapping,
} from '../shared/cisCatalogue.ts';
import type {
  CisBenchmarkVersion,
  FindingRecord,
  PassedCheckRecord,
  ScanIssueRecord,
  ScanRecord,
  WorkflowStatus,
} from '../shared/types.ts';
import { createDatabase, type ScanRepository, ScanRepository as RepoClass } from './db.ts';
import { loadDemoScanIntoRepo } from './demoSeeder.ts';
import { AiServiceError, analyzeFindingWithGemini, GEMINI_ANALYST_MODEL } from './geminiAnalyst.ts';
import { redactSecrets } from './redactor.ts';
import {
  checkScannerHealth,
  invokeRemoteCheckovScanner,
  resolveDeterministicSeverity,
  ScannerUnavailableError,
} from './scannerClient.ts';
import {
  type AuthenticatedSession,
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  DEFAULT_SESSION_TTL_MS,
  SessionStore,
  verifyAdminBearerToken,
  verifyOriginForCookieMutation,
} from './session.ts';
import {
  extractAndValidateUploads,
  MAX_TOTAL_UNCOMPRESSED_BYTES,
  MAX_UPLOAD_FILES,
  UploadValidationError,
} from './uploadGuard.ts';

interface AuthenticatedRequest extends Request {
  authSession?: AuthenticatedSession;
}

const CisVersionSchema = z.enum(['v1.5.0', 'v3.0.0']);
const WorkflowStatusSchema = z.enum(['Open', 'In Progress', 'Accepted Risk', 'Resolved']);

const UpdateFindingSchema = z.object({
  workflowStatus: WorkflowStatusSchema,
  remediationNotes: z.string().max(2000),
});

const RedactionPreviewSchema = z.object({
  snippet: z.string().max(100_000),
});

const AiAnalyzeSchema = z.object({
  findingId: z.string().min(1),
  consentConfirmed: z.boolean(),
  snippet: z.string().max(100_000).optional(),
});

function sanitizeProjectName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\r\n\t\0]/g, ' ').trim().slice(0, 120);
}

function escapeCsvField(value: string | number | null | undefined): string {
  const str = String(value ?? '');
  // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  const escaped = neutralized.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function createApp(options?: {
  dbPath?: string;
  repo?: ScanRepository;
  sessionTtlMs?: number;
}) {
  const db = options?.repo ? null : createDatabase(options?.dbPath);
  const repo = options?.repo ?? new RepoClass(db!);
  const sessionTtlMs = options?.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const sessionStore = new SessionStore(repo.getDb(), sessionTtlMs);

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_TOTAL_UNCOMPRESSED_BYTES,
      files: MAX_UPLOAD_FILES,
    },
  });

  const requireSession = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!verifyOriginForCookieMutation(req)) {
      res.status(403).json({ error: 'Cross-origin state-changing request rejected.' });
      return;
    }
    const session = sessionStore.resolveSessionFromRequest(req);
    if (!session) {
      res.status(401).json({
        error: 'Authentication required. Initialize a valid session before accessing scan data.',
      });
      return;
    }
    req.authSession = session;
    next();
  };

  app.get('/api/health', async (_req: Request, res: Response) => {
    const scanner = await checkScannerHealth();
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    const aiConfigured = Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY');

    res.json({
      backend: 'ok',
      scanner,
      ai: {
        configured: aiConfigured,
        model: GEMINI_ANALYST_MODEL,
      },
      storage: {
        type: 'sqlite',
        storesSourceCodeByDefault: false,
      },
    });
  });

  app.get('/api/session', (req: Request, res: Response) => {
    const session = sessionStore.resolveSessionFromRequest(req);
    if (!session) {
      res.status(401).json({ authenticated: false, error: 'No active session.' });
      return;
    }
    res.json({
      authenticated: true,
      ownerKind: session.ownerKind,
      expiresAt: session.expiresAt,
    });
  });

  app.post('/api/session', (req: Request, res: Response) => {
    if (!verifyOriginForCookieMutation(req)) {
      res.status(403).json({ error: 'Cross-origin session initialization rejected.' });
      return;
    }

    const existing = sessionStore.resolveSessionFromRequest(req);
    if (existing) {
      res.json({
        authenticated: true,
        ownerKind: existing.ownerKind,
        expiresAt: existing.expiresAt,
      });
      return;
    }

    const { rawToken, session } = sessionStore.createGuestSession();
    res.setHeader('Set-Cookie', buildSessionCookieHeader(rawToken, req, sessionTtlMs));
    res.status(201).json({
      authenticated: true,
      ownerKind: session.ownerKind,
      expiresAt: session.expiresAt,
    });
  });

  app.delete('/api/session', (req: Request, res: Response) => {
    if (!verifyOriginForCookieMutation(req)) {
      res.status(403).json({ error: 'Cross-origin session revocation rejected.' });
      return;
    }
    sessionStore.revokeSessionFromRequest(req);
    res.setHeader('Set-Cookie', buildClearSessionCookieHeader(req));
    res.json({ cleared: true });
  });

  app.get('/api/admin/stats', (req: Request, res: Response) => {
    const auth = verifyAdminBearerToken(req);
    if (!auth.configured) {
      res.status(503).json({
        error: 'Administrator analytics endpoint is disabled because ADMIN_API_TOKEN is not configured.',
      });
      return;
    }
    if (!auth.authorized) {
      const hasUserSession = Boolean(sessionStore.resolveSessionFromRequest(req));
      const status = auth.headerPresent || hasUserSession ? 403 : 401;
      res.status(status).json({ error: 'Administrator authorization required.' });
      return;
    }
    res.json(repo.getAdminAggregateStats());
  });

  app.get('/api/dashboard', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const cisParse = CisVersionSchema.safeParse(req.query.cisVersion ?? 'v1.5.0');
    const cisVersion: CisBenchmarkVersion = cisParse.success ? cisParse.data : 'v1.5.0';
    res.json(repo.getDashboardMetrics(req.authSession!.ownerId, cisVersion));
  });

  app.get('/api/fixtures/:name', (req: Request, res: Response) => {
    const name = String(req.params.name ?? '');
    if (name !== 'insecure-aws' && name !== 'secure-aws') {
      res.status(404).json({ error: 'Fixture not found' });
      return;
    }
    const fixtureFile = path.resolve(process.cwd(), 'fixtures', name, 'main.tf');
    if (!fs.existsSync(fixtureFile)) {
      res.status(404).json({ error: 'Fixture file missing on disk' });
      return;
    }
    const content = fs.readFileSync(fixtureFile, 'utf8');
    res.json({
      name,
      fileName: 'main.tf',
      content,
    });
  });

  app.post('/api/demo/load', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const cisParse = CisVersionSchema.safeParse(req.body?.cisVersion ?? 'v1.5.0');
    const cisVersion: CisBenchmarkVersion = cisParse.success ? cisParse.data : 'v1.5.0';
    const scan = loadDemoScanIntoRepo(repo, req.authSession!.ownerId, cisVersion);
    res.status(201).json({ scan });
  });

  app.post(
    '/api/scans',
    requireSession,
    upload.array('files', MAX_UPLOAD_FILES),
    async (req: AuthenticatedRequest, res: Response) => {
      const ownerId = req.authSession!.ownerId;
      const projectName = sanitizeProjectName(req.body?.projectName);
      if (!projectName) {
        res.status(400).json({ error: 'Project name is required before scanning.' });
        return;
      }

      const cisParse = CisVersionSchema.safeParse(req.body?.cisVersion ?? 'v1.5.0');
      if (!cisParse.success) {
        res.status(400).json({ error: 'Invalid CIS benchmark version. Supported: v1.5.0, v3.0.0.' });
        return;
      }
      const cisVersion = cisParse.data;

      try {
        const uploadedFiles = (req.files as Express.Multer.File[] | undefined)?.map((f) => ({
          originalname: f.originalname,
          buffer: f.buffer,
          size: f.size,
        }));

        const validatedFiles = extractAndValidateUploads({
          hclCode: typeof req.body?.hclCode === 'string' ? req.body.hclCode : undefined,
          uploadedFiles,
        });

        const scannerResult = await invokeRemoteCheckovScanner({
          projectName,
          files: validatedFiles,
        });

        const scanId = `scan-${crypto.randomUUID().slice(0, 12)}`;
        const now = new Date().toISOString();

        const severitySummary = { critical: 0, high: 0, medium: 0, low: 0 };
        let cisMappedCount = 0;

        const findings: FindingRecord[] = scannerResult.failedChecks.map((check, idx) => {
          const { severity, source } = resolveDeterministicSeverity(check.severity, check.checkId);
          if (severity === 'CRITICAL') severitySummary.critical += 1;
          else if (severity === 'HIGH') severitySummary.high += 1;
          else if (severity === 'MEDIUM') severitySummary.medium += 1;
          else if (severity === 'LOW') severitySummary.low += 1;

          const cis = resolveCisMapping(check.checkId, cisVersion);
          if (cis.controlId) cisMappedCount += 1;

          return {
            id: `${scanId}-f-${idx + 1}`,
            scanId,
            projectName,
            checkId: check.checkId,
            checkName: check.checkName,
            resourceType: check.resourceType,
            resourceId: check.resourceId,
            filePath: check.filePath,
            startLine: check.startLine,
            endLine: check.endLine,
            severity,
            severitySource: source,
            scanStatus: 'FAILED',
            remediationGuidance: check.guideline,
            evidenceSnippet: check.evidenceSnippet,
            cisControlId: cis.controlId,
            cisControlTitle: cis.controlTitle,
            cisSourceUrl: cis.sourceUrl,
            cisVerificationStatus: cis.verificationStatus,
            cisVersion,
            workflowStatus: 'Open',
            remediationNotes: '',
            updatedAt: now,
            createdAt: now,
          };
        });

        const passedChecks: PassedCheckRecord[] = scannerResult.passedChecks.map((p, idx) => ({
          id: `${scanId}-p-${idx + 1}`,
          scanId,
          checkId: p.checkId,
          checkName: p.checkName,
          resourceType: p.resourceType,
          resourceId: p.resourceId,
          filePath: p.filePath,
          startLine: p.startLine,
          endLine: p.endLine,
        }));

        const issues: ScanIssueRecord[] = [
          ...scannerResult.parsingErrors,
          ...scannerResult.unsupportedResources,
        ].map((issue, idx) => ({
          id: `${scanId}-i-${idx + 1}`,
          scanId,
          filePath: issue.filePath,
          issueType: issue.issueType,
          resourceType: issue.resourceType ?? null,
          message: issue.message,
        }));

        const scan: ScanRecord = {
          id: scanId,
          projectName,
          provider: 'aws',
          format: 'terraform',
          cisBenchmarkVersion: cisVersion,
          scannerVersion: scannerResult.scannerVersion,
          scanStatus: scannerResult.scanStatus,
          fileCount: scannerResult.summary.filesScanned,
          passedCount: scannerResult.summary.passedCount,
          failedCount: scannerResult.summary.failedCount,
          parsingErrorCount: scannerResult.summary.parsingErrorCount,
          unsupportedCount: scannerResult.summary.unsupportedResourceCount,
          cisMappedCount,
          severitySummary,
          isDemo: false,
          createdAt: now,
        };

        repo.saveScanResult({ ownerId, scan, findings, passedChecks, issues });

        res.status(201).json({
          scan,
          findings,
          passedChecks,
          issues,
        });
      } catch (err) {
        if (err instanceof UploadValidationError) {
          res.status(err.statusCode).json({ error: err.message });
          return;
        }
        if (err instanceof ScannerUnavailableError) {
          res.status(err.statusCode).json({
            error: err.message,
            scannerUnavailable: true,
          });
          return;
        }
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Unexpected server error during scan.',
        });
      }
    }
  );

  app.get('/api/scans', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const limit = Math.min(100, Math.max(1, Number(req.query.limit ?? 50)));
    const offset = Math.max(0, Number(req.query.offset ?? 0));
    res.json({ scans: repo.listScans(req.authSession!.ownerId, limit, offset) });
  });

  app.get('/api/scans/compare', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const baseId = String(req.query.baseId ?? '').trim();
    const targetId = String(req.query.targetId ?? '').trim();
    if (!baseId || !targetId) {
      res.status(400).json({ error: 'Both baseId and targetId query parameters are required.' });
      return;
    }
    const comparison = repo.compareScans(req.authSession!.ownerId, baseId, targetId);
    if (!comparison) {
      res.status(404).json({ error: 'One or both scans could not be found.' });
      return;
    }
    res.json(comparison);
  });

  app.get('/api/scans/:id', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const detail = repo.getScanDetail(req.authSession!.ownerId, String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    res.json(detail);
  });

  app.delete('/api/scans/:id', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const deleted = repo.deleteScan(req.authSession!.ownerId, String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.get('/api/findings', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const ownerId = req.authSession!.ownerId;
    const scanId = typeof req.query.scanId === 'string' ? req.query.scanId.trim() : undefined;
    if (scanId && !repo.getScanDetail(ownerId, scanId)) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }

    const findings = repo.listFindings(ownerId, {
      scanId,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
    });
    res.json({ findings });
  });

  app.get('/api/findings/:id', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const finding = repo.getFindingById(req.authSession!.ownerId, String(req.params.id));
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    res.json({ finding });
  });

  app.patch('/api/findings/:id', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const parsed = UpdateFindingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid finding update payload.' });
      return;
    }

    const updated = repo.updateFindingWorkflow(
      req.authSession!.ownerId,
      String(req.params.id),
      parsed.data.workflowStatus as WorkflowStatus,
      parsed.data.remediationNotes
    );
    if (!updated) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    res.json({ finding: updated });
  });

  app.post('/api/ai/preview-redaction', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const parsed = RedactionPreviewSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid snippet payload for redaction preview.' });
      return;
    }
    res.json(redactSecrets(parsed.data.snippet));
  });

  app.post('/api/ai/analyze', requireSession, async (req: AuthenticatedRequest, res: Response) => {
    const parsed = AiAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid AI analysis request.' });
      return;
    }

    const finding = repo.getFindingById(req.authSession!.ownerId, parsed.data.findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }

    const cisLabel = finding.cisControlId
      ? `${finding.cisControlId} — ${finding.cisControlTitle} (${finding.cisVerificationStatus})`
      : 'No verified CIS mapping';

    try {
      const analysis = await analyzeFindingWithGemini({
        consentConfirmed: parsed.data.consentConfirmed,
        checkId: finding.checkId,
        checkName: finding.checkName,
        resourceType: finding.resourceType,
        resourceId: finding.resourceId,
        filePath: finding.filePath,
        severity: finding.severity,
        cisLabel,
        cisVersion: finding.cisVersion,
        snippet: parsed.data.snippet ?? finding.evidenceSnippet ?? '',
      });
      res.json({ analysis });
    } catch (err) {
      if (err instanceof AiServiceError) {
        res.status(err.statusCode).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Unexpected error while running Gemini AI analysis.' });
    }
  });

  app.get('/api/cis', (req: Request, res: Response) => {
    const cisParse = CisVersionSchema.safeParse(req.query.version ?? 'v1.5.0');
    const version: CisBenchmarkVersion = cisParse.success ? cisParse.data : 'v1.5.0';
    const entries = CIS_MAPPING_CATALOGUE.filter((e) => e.version === version);
    res.json({
      versions: CIS_BENCHMARK_VERSIONS,
      activeVersion: version,
      entries,
    });
  });

  app.get('/api/reports/:scanId/export', requireSession, (req: AuthenticatedRequest, res: Response) => {
    const detail = repo.getScanDetail(req.authSession!.ownerId, String(req.params.scanId));
    if (!detail) {
      res.status(404).json({ error: 'Scan not found for report export.' });
      return;
    }

    const format = String(req.query.format ?? 'json').toLowerCase();
    const safeSlug = detail.scan.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40) || 'scan';

    if (format === 'csv') {
      const headers = [
        'Scan ID',
        'Project Name',
        'Scan Date',
        'Scanner Version',
        'CIS Benchmark Version',
        'Demonstration Data',
        'Check ID',
        'Check Name',
        'Severity',
        'Resource Type',
        'Resource ID',
        'File Path',
        'Start Line',
        'End Line',
        'CIS Control ID',
        'CIS Verification Status',
        'Workflow Status',
        'Remediation Notes',
      ];
      const rows = detail.findings.map((f) =>
        [
          detail.scan.id,
          detail.scan.projectName,
          detail.scan.createdAt,
          detail.scan.scannerVersion,
          detail.scan.cisBenchmarkVersion,
          detail.scan.isDemo ? 'YES' : 'NO',
          f.checkId,
          f.checkName,
          f.severity,
          f.resourceType,
          f.resourceId,
          f.filePath,
          f.startLine ?? '',
          f.endLine ?? '',
          f.cisControlId ?? 'No verified CIS mapping',
          f.cisVerificationStatus,
          f.workflowStatus,
          f.remediationNotes,
        ]
          .map(escapeCsvField)
          .join(',')
      );

      const csv = [headers.map(escapeCsvField).join(','), ...rows].join('\n');
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="cloudguard-${safeSlug}.csv"`);
      res.send(csv);
      return;
    }

    const payload = {
      reportGeneratedAt: new Date().toISOString(),
      scanDate: detail.scan.createdAt,
      scannerVersion: detail.scan.scannerVersion,
      cisBenchmarkVersion: detail.scan.cisBenchmarkVersion,
      isDemonstrationData: detail.scan.isDemo,
      scan: detail.scan,
      findings: detail.findings.map((f) => ({
        ...f,
        evidenceSnippet: undefined,
      })),
      passedChecks: detail.passedChecks,
      issues: detail.issues,
    };

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="cloudguard-${safeSlug}.json"`);
    res.send(JSON.stringify(payload, null, 2));
  });

  // Prevent unmatched /api/* routes from falling through to SPA HTML (200 OK)
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Multer & JSON error handler
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      res.status(400).json({ error: `File upload error: ${err.message}` });
      return;
    }
    if (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Bad request' });
      return;
    }
    next();
  });

  return app;
}
