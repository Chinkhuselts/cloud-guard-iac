import { z } from 'zod';
import type { ScannerResponse, SeverityLevel } from '../shared/types.js';
import type { ValidatedTerraformFile } from './uploadGuard.js';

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

export async function checkScannerHealth(): Promise<{
  status: 'online' | 'offline';
  urlConfigured: boolean;
  scannerUrlLabel: string;
  version: string | null;
  error: string | null;
}> {
  const baseUrl = getScannerBaseUrl();
  if (!baseUrl) {
    return {
      status: 'offline',
      urlConfigured: false,
      scannerUrlLabel: 'Not configured (set SCANNER_API_URL)',
      version: null,
      error: 'SCANNER_API_URL is not configured on the Node.js backend.',
    };
  }

  let parsedLabel = baseUrl;
  try {
    const u = new URL(baseUrl);
    parsedLabel = `${u.protocol}//${u.host}`;
  } catch {
    return {
      status: 'offline',
      urlConfigured: false,
      scannerUrlLabel: 'Invalid SCANNER_API_URL',
      version: null,
      error: 'SCANNER_API_URL is not a valid HTTP/HTTPS URL.',
    };
  }

  try {
    const res = await fetch(`${baseUrl}/health`, {
      method: 'GET',
      signal: AbortSignal.timeout(3500),
    });
    if (!res.ok) {
      return {
        status: 'offline',
        urlConfigured: true,
        scannerUrlLabel: parsedLabel,
        version: null,
        error: `Scanner health check returned HTTP ${res.status}.`,
      };
    }
    const data = (await res.json()) as { status?: string; engine?: string; version?: string };
    const isValidScanner = data.status === 'ok' && data.engine === 'checkov';
    return {
      status: isValidScanner ? 'online' : 'offline',
      urlConfigured: true,
      scannerUrlLabel: parsedLabel,
      version: isValidScanner ? (data.version ?? null) : null,
      error: isValidScanner
        ? null
        : 'Endpoint responded to /health, but is not the CloudGuard Checkov FastAPI service.',
    };
  } catch (err) {
    return {
      status: 'offline',
      urlConfigured: true,
      scannerUrlLabel: parsedLabel,
      version: null,
      error: err instanceof Error ? err.message : 'Unable to reach Python Checkov scanner service.',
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
      'Scanner service is unavailable: SCANNER_API_URL is not configured. Start the Python FastAPI Checkov service and set SCANNER_API_URL.'
    );
  }

  const timeoutMs = Number(process.env.SCANNER_TIMEOUT_MS ?? 45000);
  let response: Response;
  try {
    response = await fetch(`${baseUrl}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        project_name: params.projectName,
        provider: 'aws',
        format: 'terraform',
        files: params.files,
      }),
      signal: AbortSignal.timeout(Number.isFinite(timeoutMs) ? timeoutMs : 45000),
    });
  } catch (err) {
    throw new ScannerUnavailableError(
      `Checkov scanner service at ${baseUrl} could not be reached (${err instanceof Error ? err.message : 'network error'}).`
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
