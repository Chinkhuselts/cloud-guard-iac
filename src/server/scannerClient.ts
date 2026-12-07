import { z } from 'zod';
import type { ScannerResponse, SeverityLevel } from '../shared/types.ts';
import { getScannerBootstrapState } from './scannerBootstrap.ts';
import type { ValidatedTerraformFile } from './uploadGuard.ts';

export const ScannerResponseSchema = z.object({
  scanner: z.literal('checkov'),
  scannerVersion: z.string().min(1),
  provider: z.literal('aws'),
  format: z.literal('terraform'),
  scanStatus: z.enum(['completed', 'completed_with_errors', 'failed']),
  summary: z.object({
    filesScanned: z.number().int().nonnegative(),
    passedCount: z.number().int().nonnegative(),
    failedCount: z.number().int().nonnegative(),
    parsingErrorCount: z.number().int().nonnegative(),
    unsupportedResourceCount: z.number().int().nonnegative(),
  }),
  failedChecks: z.array(
    z.object({
      checkId: z.string().min(1),
      checkName: z.string().min(1),
      resourceType: z.string().min(1),
      resourceId: z.string().min(1),
      filePath: z.string().min(1),
      startLine: z.number().int().nullable(),
      endLine: z.number().int().nullable(),
      severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']).nullable(),
      severitySource: z.enum(['scanner', 'policy']),
      scanStatus: z.literal('FAILED'),
      guideline: z.string().nullable(),
      evidenceSnippet: z.string().nullable(),
    })
  ),
  passedChecks: z.array(
    z.object({
      checkId: z.string().min(1),
      checkName: z.string().min(1),
      resourceType: z.string().min(1),
      resourceId: z.string().min(1),
      filePath: z.string().min(1),
      startLine: z.number().int().nullable(),
      endLine: z.number().int().nullable(),
      scanStatus: z.literal('PASSED'),
    })
  ),
  parsingErrors: z.array(
    z.object({
      filePath: z.string().min(1),
      issueType: z.enum(['PARSING_ERROR', 'UNSUPPORTED_RESOURCE', 'MISSING_EVIDENCE']),
      resourceType: z.string().nullable().optional(),
      message: z.string().min(1),
    })
  ),
  unsupportedResources: z.array(
    z.object({
      filePath: z.string().min(1),
      issueType: z.enum(['PARSING_ERROR', 'UNSUPPORTED_RESOURCE', 'MISSING_EVIDENCE']),
      resourceType: z.string().nullable().optional(),
      message: z.string().min(1),
    })
  ),
});

export class ScannerUnavailableError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 503) {
    super(message);
    this.name = 'ScannerUnavailableError';
    this.statusCode = statusCode;
  }
}

const VERIFIED_SEVERITY_POLICY: Record<string, SeverityLevel> = {
  CKV_AWS_1: 'CRITICAL',
  CKV_AWS_62: 'CRITICAL',
  CKV2_AWS_40: 'CRITICAL',
  CKV_AWS_63: 'HIGH',
  CKV_AWS_24: 'CRITICAL',
  CKV_AWS_25: 'CRITICAL',
  CKV_AWS_17: 'CRITICAL',
  CKV_AWS_20: 'CRITICAL',
  CKV_AWS_49: 'HIGH',
  CKV_AWS_260: 'HIGH',
  CKV_AWS_277: 'HIGH',
  CKV_AWS_382: 'MEDIUM',
  CKV_AWS_286: 'HIGH',
  CKV_AWS_287: 'HIGH',
  CKV_AWS_288: 'HIGH',
  CKV_AWS_289: 'HIGH',
  CKV_AWS_290: 'HIGH',
  CKV_AWS_355: 'HIGH',
  CKV2_AWS_6: 'HIGH',
  CKV_AWS_19: 'HIGH',
  CKV_AWS_145: 'MEDIUM',
  CKV_AWS_16: 'HIGH',
  CKV_AWS_3: 'MEDIUM',
  CKV_AWS_40: 'MEDIUM',
  CKV_AWS_158: 'MEDIUM',
  CKV_AWS_23: 'LOW',
};

export function resolveDeterministicSeverity(
  scannerSeverity: SeverityLevel | null,
  checkId: string
): { severity: SeverityLevel; source: 'scanner' | 'policy' } {
  if (scannerSeverity) {
    return { severity: scannerSeverity, source: 'scanner' };
  }
  const policySeverity = VERIFIED_SEVERITY_POLICY[checkId.trim().toUpperCase()];
  return {
    severity: policySeverity ?? 'MEDIUM',
    source: 'policy',
  };
}

export function getScannerBaseUrl(): string | null {
  const raw = process.env.SCANNER_API_URL?.trim();
  if (!raw) return null;
  return raw.replace(/\/+$/, '');
}

export function getScannerTimeoutMs(): number {
  const raw = Number(process.env.SCANNER_TIMEOUT_MS ?? 45000);
  if (!Number.isFinite(raw) || raw < 1000) return 45000;
  return Math.min(raw, 180_000);
}

export function isProductionRuntime(): boolean {
  const nodeEnv = process.env.NODE_ENV?.trim().toLowerCase();
  if (nodeEnv === 'production') return true;
  if (nodeEnv === 'development' || nodeEnv === 'test') return false;
  const kService = process.env.K_SERVICE?.trim() ?? '';
  return Boolean(kService) && !kService.startsWith('ais-dev-');
}

export function isScannerAuthConfigured(): boolean {
  return Boolean(process.env.SCANNER_API_TOKEN?.trim());
}

function buildScannerHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) };
  const token = process.env.SCANNER_API_TOKEN?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export async function checkScannerHealth(): Promise<{
  status: 'online' | 'offline';
  healthState: 'not_configured' | 'unreachable' | 'auth_failed' | 'healthy';
  urlConfigured: boolean;
  authConfigured: boolean;
  scannerUrlLabel: string;
  version: string | null;
  error: string | null;
}> {
  const baseUrl = getScannerBaseUrl();
  const bootstrap = getScannerBootstrapState();
  const authConfigured = isScannerAuthConfigured();

  if (!baseUrl) {
    if (bootstrap.phase === 'starting') {
      return {
        status: 'offline',
        healthState: 'unreachable',
        urlConfigured: false,
        authConfigured,
        scannerUrlLabel: 'http://127.0.0.1:8001 (initializing)',
        version: null,
        error: bootstrap.message ?? 'Starting local Python FastAPI Checkov scanner service...',
      };
    }
    return {
      status: 'offline',
      healthState: 'not_configured',
      urlConfigured: false,
      authConfigured,
      scannerUrlLabel: 'Not configured (set SCANNER_API_URL)',
      version: null,
      error:
        bootstrap.phase === 'failed' && bootstrap.message
          ? bootstrap.message
          : 'SCANNER_API_URL is not configured on the Node.js backend.',
    };
  }

  let parsedLabel = baseUrl;
  try {
    const u = new URL(baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return {
        status: 'offline',
        healthState: 'not_configured',
        urlConfigured: false,
        authConfigured,
        scannerUrlLabel: 'Invalid SCANNER_API_URL',
        version: null,
        error: 'SCANNER_API_URL must use http:// or https://.',
      };
    }
    parsedLabel = `${u.protocol}//${u.host}`;
    if (u.hostname.toLowerCase() === 'scanner' && Boolean(process.env.K_SERVICE?.trim())) {
      return {
        status: 'offline',
        healthState: 'unreachable',
        urlConfigured: true,
        authConfigured,
        scannerUrlLabel: parsedLabel,
        version: null,
        error:
          'SCANNER_API_URL is currently set to the Docker Compose hostname "http://scanner:8000" in Google AI Studio Secrets / runtime environment variables. Deploy scanner-service to Cloud Run and update SCANNER_API_URL in Settings > Secrets to your Cloud Run service URL.',
      };
    }
  } catch {
    return {
      status: 'offline',
      healthState: 'not_configured',
      urlConfigured: false,
      authConfigured,
      scannerUrlLabel: 'Invalid SCANNER_API_URL',
      version: null,
      error: 'SCANNER_API_URL is not a valid HTTP/HTTPS URL.',
    };
  }

  if (isProductionRuntime() && !authConfigured) {
    return {
      status: 'offline',
      healthState: 'auth_failed',
      urlConfigured: true,
      authConfigured: false,
      scannerUrlLabel: parsedLabel,
      version: null,
      error:
        'SCANNER_API_TOKEN is required in production. Mount Secret Manager secret "cloudguard-scanner-api-token" to SCANNER_API_TOKEN.',
    };
  }

  try {
    const healthTimeoutMs = Math.min(getScannerTimeoutMs(), 6000);
    const res = await fetch(`${baseUrl}/health`, {
      method: 'GET',
      headers: buildScannerHeaders(),
      signal: AbortSignal.timeout(healthTimeoutMs),
    });

    if (res.status === 401 || res.status === 403) {
      return {
        status: 'offline',
        healthState: 'auth_failed',
        urlConfigured: true,
        authConfigured,
        scannerUrlLabel: parsedLabel,
        version: null,
        error: `Scanner authentication failed (HTTP ${res.status}). Verify SCANNER_API_TOKEN matches the Python FastAPI Checkov service.`,
      };
    }

    if (!res.ok) {
      return {
        status: 'offline',
        healthState: 'unreachable',
        urlConfigured: true,
        authConfigured,
        scannerUrlLabel: parsedLabel,
        version: null,
        error: `Scanner health check returned HTTP ${res.status}.`,
      };
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (!contentType.includes('application/json')) {
      return {
        status: 'offline',
        healthState: 'unreachable',
        urlConfigured: true,
        authConfigured,
        scannerUrlLabel: parsedLabel,
        version: null,
        error:
          'SCANNER_API_URL returned non-JSON content (check that it points to the Python Checkov FastAPI service rather than the web UI).',
      };
    }

    const data = (await res.json()) as {
      status?: string;
      engine?: string;
      version?: string;
      backend?: string;
    };
    if (data.backend === 'ok' && !data.engine) {
      return {
        status: 'offline',
        healthState: 'unreachable',
        urlConfigured: true,
        authConfigured,
        scannerUrlLabel: parsedLabel,
        version: null,
        error:
          'SCANNER_API_URL appears to point to the CloudGuard Node.js app instead of the standalone Python Checkov scanner service.',
      };
    }

    const isValidScanner = data.status === 'ok' && data.engine === 'checkov';
    return {
      status: isValidScanner ? 'online' : 'offline',
      healthState: isValidScanner ? 'healthy' : 'unreachable',
      urlConfigured: true,
      authConfigured,
      scannerUrlLabel: parsedLabel,
      version: isValidScanner ? (data.version ?? null) : null,
      error: isValidScanner
        ? null
        : 'Endpoint responded to /health, but is not the CloudGuard Checkov FastAPI service.',
    };
  } catch (err) {
    const startupNote = bootstrap.phase === 'starting' ? bootstrap.message : null;
    const causeMsg =
      err instanceof Error && err.cause instanceof Error ? err.cause.message : null;
    const detail = err instanceof Error ? err.message : 'Unable to reach Python Checkov scanner service.';
    return {
      status: 'offline',
      healthState: 'unreachable',
      urlConfigured: true,
      authConfigured,
      scannerUrlLabel: parsedLabel,
      version: null,
      error: startupNote ?? (causeMsg ? `${detail} (${causeMsg})` : detail),
    };
  }
}

export async function invokeRemoteCheckovScanner(params: {
  projectName: string;
  files: ValidatedTerraformFile[];
}): Promise<ScannerResponse> {
  const baseUrl = getScannerBaseUrl();
  if (!baseUrl) {
    throw new ScannerUnavailableError(
      'Scanner service is unavailable: SCANNER_API_URL is not configured. Deploy the Python FastAPI Checkov service and set SCANNER_API_URL.'
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(baseUrl);
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error('Invalid protocol');
    }
  } catch {
    throw new ScannerUnavailableError(
      'Scanner service is unavailable: SCANNER_API_URL must be a valid http:// or https:// URL.'
    );
  }

  if (parsedUrl.hostname.toLowerCase() === 'scanner' && Boolean(process.env.K_SERVICE?.trim())) {
    throw new ScannerUnavailableError(
      'SCANNER_API_URL is set to the Docker Compose hostname "http://scanner:8000" in Google AI Studio Secrets / runtime environment variables. Update SCANNER_API_URL to your deployed Cloud Run scanner service URL.'
    );
  }

  if (isProductionRuntime() && !isScannerAuthConfigured()) {
    throw new ScannerUnavailableError(
      'Scanner authentication is required in production: SCANNER_API_TOKEN is not configured. Mount Secret Manager secret "cloudguard-scanner-api-token".',
      503
    );
  }

  const timeoutMs = getScannerTimeoutMs();
  let response: Response;
  try {
    response = await fetch(`${baseUrl}/scan`, {
      method: 'POST',
      headers: buildScannerHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        project_name: params.projectName,
        provider: 'aws',
        format: 'terraform',
        files: params.files,
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const causeMsg =
      err instanceof Error && err.cause instanceof Error ? err.cause.message : null;
    const detail = err instanceof Error ? err.message : 'network error';
    throw new ScannerUnavailableError(
      `Checkov scanner service at ${parsedUrl.protocol}//${parsedUrl.host} could not be reached (${
        causeMsg ? `${detail}: ${causeMsg}` : detail
      }).`
    );
  }

  if (response.status === 401 || response.status === 403) {
    throw new ScannerUnavailableError(
      `Scanner authentication failed (HTTP ${response.status}). Verify SCANNER_API_TOKEN on both the Node.js backend and Python Checkov service.`,
      503
    );
  }

  if (!response.ok) {
    const bodyText = await response.text().catch(() => '');
    throw new ScannerUnavailableError(
      `Checkov scanner service returned HTTP ${response.status}: ${bodyText.slice(0, 300)}`,
      response.status === 400 ? 400 : 503
    );
  }

  const rawJson = await response.json();
  const parsed = ScannerResponseSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new ScannerUnavailableError(
      `Scanner service returned invalid schema: ${parsed.error.issues[0]?.message ?? 'unknown validation failure'}`
    );
  }

  return parsed.data;
}
