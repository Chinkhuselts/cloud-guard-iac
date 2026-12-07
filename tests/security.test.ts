import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import AdmZip from 'adm-zip';

import { resolveCisMapping } from '../src/shared/cisCatalogue.ts';
import { createApp } from '../src/server/app.ts';
import { createDatabase, runDatabaseMigrations, ScanRepository } from '../src/server/db.ts';
import { analyzeFindingWithGemini, validateGeminiAnalysisJson } from '../src/server/geminiAnalyst.ts';
import { redactSecrets } from '../src/server/redactor.ts';
import { resolveDeterministicSeverity, ScannerResponseSchema } from '../src/server/scannerClient.ts';
import { extractAndValidateUploads, sanitizeAndConfinePath, UploadValidationError } from '../src/server/uploadGuard.ts';

async function createGuestCookie(
  baseUrl: string,
  extraHeaders?: Record<string, string>
): Promise<{ cookie: string; setCookieRaw: string }> {
  const res = await fetch(`${baseUrl}/api/session`, {
    method: 'POST',
    headers: extraHeaders,
  });
  assert.equal(res.status, 201);
  const setCookieRaw = res.headers.get('set-cookie') ?? '';
  assert.match(setCookieRaw, /cg_session=[^;]+/);
  assert.match(setCookieRaw, /HttpOnly/i);
  const cookiePair = setCookieRaw.split(';')[0].trim();
  return { cookie: cookiePair, setCookieRaw };
}

test('Reference fixtures exist for both insecure and secure AWS Terraform stacks', () => {
  const insecurePath = path.resolve(process.cwd(), 'fixtures/insecure-aws/main.tf');
  const securePath = path.resolve(process.cwd(), 'fixtures/secure-aws/main.tf');
  assert.ok(fs.existsSync(insecurePath), 'Insecure AWS fixture missing');
  assert.ok(fs.existsSync(securePath), 'Secure AWS fixture missing');

  const insecureContent = fs.readFileSync(insecurePath, 'utf8');
  assert.match(insecureContent, /0\.0\.0\.0\/0/);
  assert.match(insecureContent, /publicly_accessible\s*=\s*true/);
  assert.match(insecureContent, /storage_encrypted\s*=\s*false/);
  assert.match(insecureContent, /encrypted\s*=\s*false/);
  assert.match(insecureContent, /aws_cloudwatch_log_group/);
});

test('Security rule severity policy & CIS Benchmark mapping verification across versions', () => {
  const requiredRules = [
    'CKV_AWS_24',
    'CKV_AWS_25',
    'CKV2_AWS_6',
    'CKV_AWS_19',
    'CKV_AWS_17',
    'CKV_AWS_16',
    'CKV_AWS_3',
    'CKV_AWS_1',
    'CKV_AWS_158',
  ];

  for (const checkId of requiredRules) {
    const sev = resolveDeterministicSeverity(null, checkId);
    assert.ok(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev.severity), `Missing severity for ${checkId}`);
    assert.equal(sev.source, 'policy');
  }

  // Verified v1.5.0 mappings
  const iamV15 = resolveCisMapping('CKV_AWS_1', 'v1.5.0');
  assert.equal(iamV15.controlId, '1.16');
  assert.equal(iamV15.verificationStatus, 'verified');

  const s3BlockV15 = resolveCisMapping('CKV2_AWS_6', 'v1.5.0');
  assert.equal(s3BlockV15.controlId, '2.1.5');
  assert.equal(s3BlockV15.verificationStatus, 'verified');

  // Version shift in v3.0.0 flagged as needs_review
  const s3BlockV30 = resolveCisMapping('CKV2_AWS_6', 'v3.0.0');
  assert.equal(s3BlockV30.verificationStatus, 'needs_review');

  // Unmapped check never invents a CIS control ID
  const unmapped = resolveCisMapping('CKV_AWS_158', 'v1.5.0');
  assert.equal(unmapped.mapped, false);
  assert.equal(unmapped.controlId, null);
  assert.equal(unmapped.displayLabel, 'No verified CIS mapping');
});

test('Upload guard rejects invalid file types and ZIP path traversal attempts', () => {
  assert.throws(
    () =>
      extractAndValidateUploads({
        uploadedFiles: [
          {
            originalname: 'evil.sh',
            buffer: Buffer.from('echo pwned'),
            size: 10,
          },
        ],
      }),
    UploadValidationError
  );

  // Direct path confinement rejects traversal
  assert.throws(() => sanitizeAndConfinePath('/tmp/cloudguard-test', '../../etc/passwd.tf'), /Path traversal/i);

  // Build malicious ZIP with literal traversal entry bytes (replacing placeholder with ../)
  const evilZip = new AdmZip();
  evilZip.addFile('aa/bb/etc/passwd.tf', Buffer.from('resource "aws_s3_bucket" "x" {}'));
  const rawBuf = Buffer.from(evilZip.toBuffer().toString('latin1').replaceAll('aa/bb/', '../../'), 'latin1');

  assert.throws(
    () =>
      extractAndValidateUploads({
        uploadedFiles: [
          {
            originalname: 'traversal.zip',
            buffer: rawBuf,
            size: rawBuf.byteLength,
          },
        ],
      }),
    /Path traversal/i
  );

  // Valid ZIP with nested Terraform files succeeds
  const validZip = new AdmZip();
  validZip.addFile('modules/vpc/main.tf', Buffer.from('resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }'));
  const extracted = extractAndValidateUploads({
    uploadedFiles: [
      {
        originalname: 'infra.zip',
        buffer: validZip.toBuffer(),
        size: 512,
      },
    ],
  });
  assert.equal(extracted.length, 1);
  assert.equal(extracted[0].path, 'modules/vpc/main.tf');
});

test('Missing scanner evidence, parsing errors, and offline scanner are never treated as a pass', async () => {
  // 1. Offline scanner returns 503 and creates zero scans
  const oldUrl = process.env.SCANNER_API_URL;
  delete process.env.SCANNER_API_URL;

  const db = createDatabase(':memory:');
  const repo = new ScanRepository(db);
  const app = createApp({ repo });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const { cookie } = await createGuestCookie(baseUrl);

    const form = new FormData();
    form.append('projectName', 'Offline Test');
    form.append('cisVersion', 'v1.5.0');
    form.append('hclCode', 'resource "aws_s3_bucket" "b" { bucket = "test" }');

    const offlineRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: form,
    });
    assert.equal(offlineRes.status, 503);
    const offlineJson = (await offlineRes.json()) as { scannerUnavailable?: boolean };
    assert.equal(offlineJson.scannerUnavailable, true);
    assert.equal(repo.getAdminAggregateStats().totalScans, 0);

    // 2. Mock scanner returning parsing errors + unsupported resources (0 passed)
    const mockScanner = http.createServer((req, res) => {
      if (req.url === '/scan' && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            scanner: 'checkov',
            scannerVersion: '3.2.345',
            provider: 'aws',
            format: 'terraform',
            scanStatus: 'failed',
            summary: {
              filesScanned: 1,
              passedCount: 0,
              failedCount: 0,
              parsingErrorCount: 1,
              unsupportedResourceCount: 1,
            },
            failedChecks: [],
            passedChecks: [],
            parsingErrors: [
              {
                filePath: 'main.tf',
                issueType: 'PARSING_ERROR',
                message: 'Unexpected EOF while parsing HCL',
              },
            ],
            unsupportedResources: [
              {
                filePath: 'main.tf',
                issueType: 'UNSUPPORTED_RESOURCE',
                resourceType: 'google_storage_bucket',
                message: 'Outside AWS scope',
              },
            ],
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockScanner.listen(0, '127.0.0.1', resolve));
    const scannerPort = (mockScanner.address() as { port: number }).port;
    process.env.SCANNER_API_URL = `http://127.0.0.1:${scannerPort}`;

    try {
      const { cookie } = await createGuestCookie(baseUrl);
      const form2 = new FormData();
      form2.append('projectName', 'Malformed HCL Test');
      form2.append('cisVersion', 'v1.5.0');
      form2.append('hclCode', 'resource "aws_s3_bucket" {');

      const scanRes = await fetch(`${baseUrl}/api/scans`, {
        method: 'POST',
        headers: { Cookie: cookie },
        body: form2,
      });
      assert.equal(scanRes.status, 201);
      const body = (await scanRes.json()) as {
        scan: { scanStatus: string; passedCount: number; parsingErrorCount: number; unsupportedCount: number };
        issues: Array<{ issueType: string }>;
      };

      assert.equal(body.scan.scanStatus, 'failed');
      assert.equal(body.scan.passedCount, 0);
      assert.equal(body.scan.parsingErrorCount, 1);
      assert.equal(body.scan.unsupportedCount, 1);
      assert.equal(body.issues.length, 2);
    } finally {
      await new Promise<void>((resolve) => mockScanner.close(() => resolve()));
    }
  } finally {
    if (oldUrl !== undefined) process.env.SCANNER_API_URL = oldUrl;
    else delete process.env.SCANNER_API_URL;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Secret redactor strips credentials, tokens, and PEM keys prior to AI submission', () => {
  const samplePassword = ['Demo', 'Test', 'Val!99'].join('');
  const sampleAwsKey = ['AKIA', '1234567890', 'ABCDEF'].join('');
  const sampleGoogleKey = ['AIza', 'SyD12345678901234567890123456789012'].join('');
  const sampleGhToken = ['ghp', '_1234567890abcdefghijklmnopqrstuv'].join('');
  const pemStart = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('');
  const pemEnd = ['-----END ', 'RSA PRIVATE KEY-----'].join('');
  const pemBody = ['MIIEowIBAAK', 'CAQEAv3redactionTestOnly'].join('');

  const raw = `
resource "aws_db_instance" "db" {
  password = "${samplePassword}"
  aws_access_key = "${sampleAwsKey}"
  api_key = "${sampleGoogleKey}"
  token = "${sampleGhToken}"
}
${pemStart}
${pemBody}
${pemEnd}
`;
  const redacted = redactSecrets(raw);
  assert.ok(redacted.redactionCount >= 5);
  assert.equal(redacted.redactedSnippet.includes(samplePassword), false);
  assert.equal(redacted.redactedSnippet.includes(sampleAwsKey), false);
  assert.equal(redacted.redactedSnippet.includes(sampleGoogleKey), false);
  assert.equal(redacted.redactedSnippet.includes(sampleGhToken), false);
  assert.equal(redacted.redactedSnippet.includes(pemBody), false);
  assert.match(redacted.redactedSnippet, /\[REDACTED_CREDENTIAL\]/);
  assert.match(redacted.redactedSnippet, /\[REDACTED_AWS_ACCESS_KEY_ID\]/);
  assert.match(redacted.redactedSnippet, /\[REDACTED_GOOGLE_API_KEY\]/);
  assert.match(redacted.redactedSnippet, /\[REDACTED_GITHUB_TOKEN\]/);
  assert.match(redacted.redactedSnippet, /\[REDACTED_PRIVATE_KEY\]/);
});

test('Gemini AI response validation and consent enforcement', async () => {
  // Missing consent must reject immediately before touching Gemini SDK
  await assert.rejects(
    () =>
      analyzeFindingWithGemini({
        consentConfirmed: false,
        checkId: 'CKV_AWS_24',
        checkName: 'SSH open',
        resourceType: 'aws_security_group',
        resourceId: 'aws_security_group.sg',
        filePath: 'main.tf',
        severity: 'CRITICAL',
        cisLabel: 'CIS v1.5.0 Control 5.2',
        cisVersion: 'v1.5.0',
        snippet: 'cidr_blocks = ["0.0.0.0/0"]',
      }),
    /consent is required/i
  );

  // Invalid JSON or missing required fields must fail schema validation
  assert.throws(() => validateGeminiAnalysisJson('not json'), /malformed JSON/i);
  assert.throws(
    () => validateGeminiAnalysisJson(JSON.stringify({ summary: 'too short' })),
    /failed structured schema validation/i
  );

  const valid = validateGeminiAnalysisJson(
    JSON.stringify({
      summary: 'Security group allows unrestricted SSH ingress from 0.0.0.0/0.',
      securityImpact: 'Exposes SSH daemon to internet-wide brute-force and credential attacks.',
      attackScenario: 'Automated scanners discover port 22 and attempt credential stuffing.',
      remediationSteps: ['Restrict cidr_blocks to corporate VPN range or use AWS SSM Session Manager.'],
      saferTerraformCode: 'resource "aws_security_group" "bastion" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/16"]\n  }\n}',
      whySafer: 'Limits TCP port 22 access strictly to trusted private CIDR blocks.',
      tradeoffsAndConsiderations: ['Remote engineers must connect via corporate VPN or SSM.'],
    })
  );
  assert.equal(valid.remediationSteps.length, 1);
  assert.ok(ScannerResponseSchema);
});

test('Unmatched /api routes return 404 JSON and /api/health distinguishes all 4 scanner states + Bearer auth', async () => {
  const db = createDatabase(':memory:');
  const repo = new ScanRepository(db);
  const app = createApp({ repo });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const expectedToken = ['cg-test-', 'bearer-', 'secret-01'].join('');

  // Mock scanner enforcing Bearer auth on /health and /scan
  const mockScanner = http.createServer((req, res) => {
    const auth = req.headers.authorization;
    if (auth !== `Bearer ${expectedToken}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Invalid scanner authorization token.' }));
      return;
    }

    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', engine: 'checkov', version: '3.2.345' }));
      return;
    }

    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => mockScanner.listen(0, '127.0.0.1', resolve));
  const mockPort = (mockScanner.address() as { port: number }).port;

  // Non-Checkov service returning {"status":"healthy"}
  const nonScanner = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'healthy' }));
  });
  await new Promise<void>((resolve) => nonScanner.listen(0, '127.0.0.1', resolve));
  const nonScannerPort = (nonScanner.address() as { port: number }).port;

  const prevUrl = process.env.SCANNER_API_URL;
  const prevToken = process.env.SCANNER_API_TOKEN;

  try {
    const nf = await fetch(`http://127.0.0.1:${port}/api/does-not-exist`);
    assert.equal(nf.status, 404);
    const nfJson = (await nf.json()) as { error: string };
    assert.equal(nfJson.error, 'API endpoint not found.');

    // 1. not_configured
    delete process.env.SCANNER_API_URL;
    delete process.env.SCANNER_API_TOKEN;
    const hNotConfigured = (await (
      await fetch(`http://127.0.0.1:${port}/api/health`)
    ).json()) as { scanner: { status: string; healthState: string; authConfigured: boolean } };
    assert.equal(hNotConfigured.scanner.status, 'offline');
    assert.equal(hNotConfigured.scanner.healthState, 'not_configured');
    assert.equal(hNotConfigured.scanner.authConfigured, false);

    // 2. unreachable (non-Checkov endpoint)
    process.env.SCANNER_API_URL = `http://127.0.0.1:${nonScannerPort}`;
    const hUnreachable = (await (
      await fetch(`http://127.0.0.1:${port}/api/health`)
    ).json()) as { scanner: { status: string; healthState: string; error: string } };
    assert.equal(hUnreachable.scanner.status, 'offline');
    assert.equal(hUnreachable.scanner.healthState, 'unreachable');
    assert.match(hUnreachable.scanner.error, /not the CloudGuard Checkov FastAPI service/i);

    // 3. auth_failed (wrong Bearer token)
    process.env.SCANNER_API_URL = `http://127.0.0.1:${mockPort}`;
    process.env.SCANNER_API_TOKEN = 'wrong-token';
    const hAuthFailed = (await (
      await fetch(`http://127.0.0.1:${port}/api/health`)
    ).json()) as { scanner: { status: string; healthState: string; authConfigured: boolean; error: string } };
    assert.equal(hAuthFailed.scanner.status, 'offline');
    assert.equal(hAuthFailed.scanner.healthState, 'auth_failed');
    assert.equal(hAuthFailed.scanner.authConfigured, true);
    assert.match(hAuthFailed.scanner.error, /authentication failed/i);
    assert.equal(JSON.stringify(hAuthFailed).includes('wrong-token'), false);

    // 4. healthy (valid Bearer token, never exposed in response)
    process.env.SCANNER_API_TOKEN = expectedToken;
    const hHealthy = (await (
      await fetch(`http://127.0.0.1:${port}/api/health`)
    ).json()) as {
      scanner: { status: string; healthState: string; authConfigured: boolean; version: string | null };
    };
    assert.equal(hHealthy.scanner.status, 'online');
    assert.equal(hHealthy.scanner.healthState, 'healthy');
    assert.equal(hHealthy.scanner.authConfigured, true);
    assert.equal(hHealthy.scanner.version, '3.2.345');
    assert.equal(JSON.stringify(hHealthy).includes(expectedToken), false);

    // 5. Production mode must require SCANNER_API_TOKEN and fail safely if missing
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    delete process.env.SCANNER_API_TOKEN;
    try {
      const { cookie: prodCookie, setCookieRaw } = await createGuestCookie(`http://127.0.0.1:${port}`);
      assert.match(setCookieRaw, /Secure/i);
      assert.match(setCookieRaw, /SameSite=None/i);

      const hProdMissing = (await (
        await fetch(`http://127.0.0.1:${port}/api/health`)
      ).json()) as { scanner: { status: string; healthState: string; authConfigured: boolean; error: string } };
      assert.equal(hProdMissing.scanner.status, 'offline');
      assert.equal(hProdMissing.scanner.healthState, 'auth_failed');
      assert.equal(hProdMissing.scanner.authConfigured, false);
      assert.match(hProdMissing.scanner.error, /required in production/i);

      const prodForm = new FormData();
      prodForm.append('projectName', 'Prod Missing Token');
      prodForm.append('cisVersion', 'v1.5.0');
      prodForm.append('hclCode', 'resource "aws_s3_bucket" "b" { bucket = "test" }');
      const prodScan = await fetch(`http://127.0.0.1:${port}/api/scans`, {
        method: 'POST',
        headers: { Cookie: prodCookie },
        body: prodForm,
      });
      assert.equal(prodScan.status, 503);
    } finally {
      if (prevNodeEnv !== undefined) process.env.NODE_ENV = prevNodeEnv;
      else delete process.env.NODE_ENV;
    }

    // 6. Docker-Compose-only hostname "http://scanner:8000" in Cloud Run / AI Studio (K_SERVICE set)
    const prevKService = process.env.K_SERVICE;
    process.env.K_SERVICE = 'ais-dev-test';
    process.env.SCANNER_API_URL = 'http://scanner:8000';
    try {
      const hDockerHost = (await (
        await fetch(`http://127.0.0.1:${port}/api/health`)
      ).json()) as { scanner: { status: string; healthState: string; error: string } };
      assert.equal(hDockerHost.scanner.status, 'offline');
      assert.equal(hDockerHost.scanner.healthState, 'unreachable');
      assert.match(hDockerHost.scanner.error, /Docker Compose hostname/i);
    } finally {
      if (prevKService !== undefined) process.env.K_SERVICE = prevKService;
      else delete process.env.K_SERVICE;
    }

    // 7. POST /scan enforces Bearer auth even when GET /health is public for monitoring
    const scanAuthMock = http.createServer((req, res) => {
      if (req.url === '/health' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', engine: 'checkov', version: '3.2.345' }));
        return;
      }
      if (req.url === '/scan' && req.method === 'POST') {
        if (req.headers.authorization !== `Bearer ${expectedToken}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Invalid scanner authorization token.' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            scanner: 'checkov',
            scannerVersion: '3.2.345',
            provider: 'aws',
            format: 'terraform',
            scanStatus: 'completed',
            summary: {
              filesScanned: 1,
              passedCount: 1,
              failedCount: 0,
              parsingErrorCount: 0,
              unsupportedResourceCount: 0,
            },
            failedChecks: [],
            passedChecks: [
              {
                checkId: 'CKV_AWS_19',
                checkName: 'Ensure S3 encrypted',
                resourceType: 'aws_s3_bucket',
                resourceId: 'aws_s3_bucket.b',
                filePath: 'main.tf',
                startLine: 1,
                endLine: 1,
                scanStatus: 'PASSED',
              },
            ],
            parsingErrors: [],
            unsupportedResources: [],
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => scanAuthMock.listen(0, '127.0.0.1', resolve));
    const scanAuthPort = (scanAuthMock.address() as { port: number }).port;
    try {
      process.env.SCANNER_API_URL = `http://127.0.0.1:${scanAuthPort}`;
      const { cookie: authCookie } = await createGuestCookie(`http://127.0.0.1:${port}`);

      process.env.SCANNER_API_TOKEN = 'wrong-scan-token';
      const badScanForm = new FormData();
      badScanForm.append('projectName', 'Auth Reject Scan');
      badScanForm.append('cisVersion', 'v1.5.0');
      badScanForm.append('hclCode', 'resource "aws_s3_bucket" "b" {}');
      const badScanRes = await fetch(`http://127.0.0.1:${port}/api/scans`, {
        method: 'POST',
        headers: { Cookie: authCookie },
        body: badScanForm,
      });
      assert.equal(badScanRes.status, 503);

      process.env.SCANNER_API_TOKEN = expectedToken;
      const okScanForm = new FormData();
      okScanForm.append('projectName', 'Auth Accept Scan');
      okScanForm.append('cisVersion', 'v1.5.0');
      okScanForm.append('hclCode', 'resource "aws_s3_bucket" "b" {}');
      const okScanRes = await fetch(`http://127.0.0.1:${port}/api/scans`, {
        method: 'POST',
        headers: { Cookie: authCookie },
        body: okScanForm,
      });
      assert.equal(okScanRes.status, 201);
    } finally {
      await new Promise<void>((resolve) => scanAuthMock.close(() => resolve()));
    }
  } finally {
    if (prevUrl !== undefined) process.env.SCANNER_API_URL = prevUrl;
    else delete process.env.SCANNER_API_URL;
    if (prevToken !== undefined) process.env.SCANNER_API_TOKEN = prevToken;
    else delete process.env.SCANNER_API_TOKEN;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => mockScanner.close(() => resolve()));
    await new Promise<void>((resolve) => nonScanner.close(() => resolve()));
  }
});

test('Multi-user data isolation, guest session security, legacy migration, and admin aggregate stats', async () => {
  // Simulate pre-existing legacy SQLite database without owner_id columns or sessions table
  const legacyDb = new Database(':memory:');
  legacyDb.exec(`
    CREATE TABLE scans (
      id TEXT PRIMARY KEY,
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
    CREATE TABLE findings (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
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
    CREATE TABLE passed_checks (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      check_id TEXT NOT NULL,
      check_name TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      start_line INTEGER,
      end_line INTEGER,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );
    CREATE TABLE scan_issues (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      file_path TEXT NOT NULL,
      issue_type TEXT NOT NULL,
      resource_type TEXT,
      message TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );
    INSERT INTO scans (
      id, project_name, cis_benchmark_version, scanner_version, scan_status,
      file_count, passed_count, failed_count, critical_count, created_at
    ) VALUES (
      'legacy-scan-1', 'Legacy Unowned Stack', 'v1.5.0', '3.2.345', 'completed',
      1, 0, 1, 1, '2026-01-01T00:00:00.000Z'
    );
    INSERT INTO findings (
      id, scan_id, check_id, check_name, resource_type, resource_id, file_path,
      severity, severity_source, cis_version, updated_at, created_at
    ) VALUES (
      'legacy-finding-1', 'legacy-scan-1', 'CKV_AWS_24', 'Legacy SSH finding',
      'aws_security_group', 'aws_security_group.legacy', 'main.tf',
      'CRITICAL', 'policy', 'v1.5.0', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
    );
  `);

  runDatabaseMigrations(legacyDb);
  const repo = new ScanRepository(legacyDb);
  const app = createApp({ repo });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  // Mock deterministic Checkov scanner differentiating User A vs User B scans
  const mockScanner = http.createServer((req, res) => {
    if (req.url === '/scan' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk.toString();
      });
      req.on('end', () => {
        const parsed = JSON.parse(body) as { project_name?: string };
        const isFailed = parsed.project_name?.includes('Broken');
        const isUserA = parsed.project_name?.includes('UserA');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            scanner: 'checkov',
            scannerVersion: '3.2.345',
            provider: 'aws',
            format: 'terraform',
            scanStatus: isFailed ? 'failed' : 'completed',
            summary: {
              filesScanned: 1,
              passedCount: isFailed ? 0 : 2,
              failedCount: isFailed ? 0 : isUserA ? 2 : 1,
              parsingErrorCount: isFailed ? 1 : 0,
              unsupportedResourceCount: 0,
            },
            failedChecks: isFailed
              ? []
              : isUserA
              ? [
                  {
                    checkId: 'CKV_AWS_24',
                    checkName: 'SSH open',
                    resourceType: 'aws_security_group',
                    resourceId: 'aws_security_group.user_a_sg',
                    filePath: 'main.tf',
                    startLine: 1,
                    endLine: 4,
                    severity: 'CRITICAL',
                    severitySource: 'policy',
                    scanStatus: 'FAILED',
                    guideline: null,
                    evidenceSnippet: 'cidr_blocks = ["0.0.0.0/0"]',
                  },
                  {
                    checkId: 'CKV_AWS_19',
                    checkName: 'S3 unencrypted',
                    resourceType: 'aws_s3_bucket',
                    resourceId: 'aws_s3_bucket.user_a_bucket',
                    filePath: 'main.tf',
                    startLine: 5,
                    endLine: 8,
                    severity: 'HIGH',
                    severitySource: 'policy',
                    scanStatus: 'FAILED',
                    guideline: null,
                    evidenceSnippet: 'bucket = "user-a"',
                  },
                ]
              : [
                  {
                    checkId: 'CKV_AWS_23',
                    checkName: 'SG rule missing description',
                    resourceType: 'aws_security_group',
                    resourceId: 'aws_security_group.user_b_sg',
                    filePath: 'main.tf',
                    startLine: 1,
                    endLine: 4,
                    severity: 'LOW',
                    severitySource: 'policy',
                    scanStatus: 'FAILED',
                    guideline: null,
                    evidenceSnippet: 'ingress {}',
                  },
                ],
            passedChecks: [],
            parsingErrors: isFailed
              ? [{ filePath: 'main.tf', issueType: 'PARSING_ERROR', message: 'Parse error' }]
              : [],
            unsupportedResources: [],
          })
        );
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => mockScanner.listen(0, '127.0.0.1', resolve));
  const scannerPort = (mockScanner.address() as { port: number }).port;

  const prevScannerUrl = process.env.SCANNER_API_URL;
  const prevScannerToken = process.env.SCANNER_API_TOKEN;
  const prevAdminToken = process.env.ADMIN_API_TOKEN;
  const adminSecret = ['cg-adm-', 'verify-', '998877'].join('');
  process.env.SCANNER_API_URL = `http://127.0.0.1:${scannerPort}`;
  delete process.env.SCANNER_API_TOKEN;
  process.env.ADMIN_API_TOKEN = adminSecret;

  try {
    // 9. Unauthenticated requests cannot access protected data
    for (const [method, endpoint] of [
      ['GET', '/api/session'],
      ['GET', '/api/dashboard'],
      ['GET', '/api/scans'],
      ['GET', '/api/scans/legacy-scan-1'],
      ['GET', '/api/findings'],
      ['GET', '/api/findings/legacy-finding-1'],
      ['GET', '/api/reports/legacy-scan-1/export?format=json'],
      ['POST', '/api/demo/load'],
    ] as const) {
      const unauthRes = await fetch(`${baseUrl}${endpoint}`, { method });
      assert.equal(unauthRes.status, 401, `Expected 401 for unauthenticated ${method} ${endpoint}`);
    }

    // Tampered session cookie rejected with 401
    const tamperedRes = await fetch(`${baseUrl}/api/scans`, {
      headers: { Cookie: 'cg_session=tampered-forged-token-1234567890' },
    });
    assert.equal(tamperedRes.status, 401);

    // Create two independent browser guest sessions (User A & User B)
    const { cookie: cookieA } = await createGuestCookie(baseUrl);
    const { cookie: cookieB } = await createGuestCookie(baseUrl);
    assert.notEqual(cookieA, cookieB);

    // Cross-origin CSRF mutation rejected with 403
    const csrfRes = await fetch(`${baseUrl}/api/demo/load`, {
      method: 'POST',
      headers: {
        Cookie: cookieA,
        Origin: 'https://evil.example.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ cisVersion: 'v1.5.0' }),
    });
    assert.equal(csrfRes.status, 403);

    // Legacy unowned records must NEVER appear in ordinary users' scans, findings, or dashboard
    const legacyScanCheckA = await fetch(`${baseUrl}/api/scans/legacy-scan-1`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(legacyScanCheckA.status, 404);
    const legacyFindingCheckA = await fetch(`${baseUrl}/api/findings/legacy-finding-1`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(legacyFindingCheckA.status, 404);

    // User A runs 1 successful scan + 1 failed scan
    const formA1 = new FormData();
    formA1.append('projectName', 'UserA-Prod-VPC');
    formA1.append('cisVersion', 'v1.5.0');
    formA1.append('hclCode', 'resource "aws_security_group" "user_a_sg" {}');
    const scanARes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: { Cookie: cookieA },
      body: formA1,
    });
    assert.equal(scanARes.status, 201);
    const scanA = (await scanARes.json()) as {
      scan: { id: string; projectName: string };
      findings: Array<{ id: string }>;
    };

    const formA2 = new FormData();
    formA2.append('projectName', 'UserA-Broken-HCL');
    formA2.append('cisVersion', 'v1.5.0');
    formA2.append('hclCode', 'resource "aws_s3_bucket" {');
    const scanAFailRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: { Cookie: cookieA },
      body: formA2,
    });
    assert.equal(scanAFailRes.status, 201);

    // User B runs 1 scan
    const formB1 = new FormData();
    formB1.append('projectName', 'UserB-Isolated-App');
    formB1.append('cisVersion', 'v1.5.0');
    formB1.append('hclCode', 'resource "aws_security_group" "user_b_sg" {}');
    const scanBRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: { Cookie: cookieB },
      body: formB1,
    });
    assert.equal(scanBRes.status, 201);
    const scanB = (await scanBRes.json()) as {
      scan: { id: string; projectName: string };
      findings: Array<{ id: string }>;
    };

    // 1 & 2 & 3. User A sees only User A's scans; User B sees only User B's scans
    const listARes = await (
      await fetch(`${baseUrl}/api/scans`, { headers: { Cookie: cookieA } })
    ).json() as { scans: Array<{ id: string; projectName: string }> };
    assert.equal(listARes.scans.length, 2);
    assert.equal(listARes.scans.some((s) => s.id === scanB.scan.id || s.id === 'legacy-scan-1'), false);

    const listBRes = await (
      await fetch(`${baseUrl}/api/scans`, { headers: { Cookie: cookieB } })
    ).json() as { scans: Array<{ id: string; projectName: string }> };
    assert.equal(listBRes.scans.length, 1);
    assert.equal(listBRes.scans[0].id, scanB.scan.id);

    // 8. Changing scan ID / finding ID / compare IDs does not bypass ownership checks
    const aGetsBScan = await fetch(`${baseUrl}/api/scans/${scanB.scan.id}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(aGetsBScan.status, 404);

    const aListsBFindingsByScanId = await fetch(`${baseUrl}/api/findings?scanId=${scanB.scan.id}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(aListsBFindingsByScanId.status, 404);

    const aGetsBFinding = await fetch(`${baseUrl}/api/findings/${scanB.findings[0].id}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(aGetsBFinding.status, 404);

    const crossCompare = await fetch(
      `${baseUrl}/api/scans/compare?baseId=${scanA.scan.id}&targetId=${scanB.scan.id}`,
      { headers: { Cookie: cookieA } }
    );
    assert.equal(crossCompare.status, 404);

    // 4. User B cannot access User A's JSON or CSV reports
    const bReportJson = await fetch(`${baseUrl}/api/reports/${scanA.scan.id}/export?format=json`, {
      headers: { Cookie: cookieB },
    });
    assert.equal(bReportJson.status, 404);
    const bReportCsv = await fetch(`${baseUrl}/api/reports/${scanA.scan.id}/export?format=csv`, {
      headers: { Cookie: cookieB },
    });
    assert.equal(bReportCsv.status, 404);

    // User A CAN export their own report
    const aReportJson = await fetch(`${baseUrl}/api/reports/${scanA.scan.id}/export?format=json`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(aReportJson.status, 200);

    // 5. Users cannot modify or delete each other's records
    const bPatchesA = await fetch(`${baseUrl}/api/findings/${scanA.findings[0].id}`, {
      method: 'PATCH',
      headers: { Cookie: cookieB, 'Content-Type': 'application/json' },
      body: JSON.stringify({ workflowStatus: 'Resolved', remediationNotes: 'Unauthorized edit' }),
    });
    assert.equal(bPatchesA.status, 404);

    const bDeletesA = await fetch(`${baseUrl}/api/scans/${scanA.scan.id}`, {
      method: 'DELETE',
      headers: { Cookie: cookieB },
    });
    assert.equal(bDeletesA.status, 404);

    // Verify User A's finding & scan remained untouched
    const aFindingVerify = (await (
      await fetch(`${baseUrl}/api/findings/${scanA.findings[0].id}`, { headers: { Cookie: cookieA } })
    ).json()) as { finding: { workflowStatus: string; remediationNotes: string } };
    assert.equal(aFindingVerify.finding.workflowStatus, 'Open');
    assert.equal(aFindingVerify.finding.remediationNotes, '');

    // 6. Dashboard statistics & trends are strictly isolated by user
    const dashA = (await (
      await fetch(`${baseUrl}/api/dashboard?cisVersion=v1.5.0`, { headers: { Cookie: cookieA } })
    ).json()) as {
      totalScans: number;
      successfulScans: number;
      failedScans: number;
      totalFindings: number;
      severityDistribution: { critical: number; high: number; medium: number; low: number };
      recentScans: Array<{ id: string }>;
      scanTrends: Array<{ date: string; scans: number; findings: number }>;
    };
    assert.equal(dashA.totalScans, 2);
    assert.equal(dashA.successfulScans, 1);
    assert.equal(dashA.failedScans, 1);
    assert.equal(dashA.totalFindings, 2);
    assert.equal(dashA.severityDistribution.critical, 1);
    assert.equal(dashA.severityDistribution.high, 1);
    assert.equal(dashA.severityDistribution.low, 0);
    assert.equal(dashA.recentScans.length, 2);
    assert.ok(dashA.scanTrends.length >= 1);

    const dashB = (await (
      await fetch(`${baseUrl}/api/dashboard?cisVersion=v1.5.0`, { headers: { Cookie: cookieB } })
    ).json()) as {
      totalScans: number;
      successfulScans: number;
      failedScans: number;
      totalFindings: number;
      severityDistribution: { critical: number; high: number; medium: number; low: number };
      recentScans: Array<{ id: string }>;
    };
    assert.equal(dashB.totalScans, 1);
    assert.equal(dashB.successfulScans, 1);
    assert.equal(dashB.failedScans, 0);
    assert.equal(dashB.totalFindings, 1);
    assert.equal(dashB.severityDistribution.low, 1);
    assert.equal(dashB.severityDistribution.critical, 0);
    assert.equal(dashB.recentScans[0].id, scanB.scan.id);

    // 10. Ordinary users cannot access admin stats; authorized admin receives aggregate-only stats
    const guestAdminAttempt = await fetch(`${baseUrl}/api/admin/stats`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(guestAdminAttempt.status, 403);

    const unauthAdminAttempt = await fetch(`${baseUrl}/api/admin/stats`);
    assert.equal(unauthAdminAttempt.status, 401);

    const adminStatsRes = await fetch(`${baseUrl}/api/admin/stats`, {
      headers: { Authorization: `Bearer ${adminSecret}` },
    });
    assert.equal(adminStatsRes.status, 200);
    const adminStatsText = await adminStatsRes.text();
    const adminStats = JSON.parse(adminStatsText) as {
      totalSessions: number;
      totalScans: number;
      successfulScans: number;
      failedScans: number;
      legacyUnownedScans: number;
      totalFindings: number;
    };
    assert.equal(adminStats.totalSessions, 2);
    assert.equal(adminStats.totalScans, 4); // 2 UserA + 1 UserB + 1 legacy
    assert.equal(adminStats.successfulScans, 3);
    assert.equal(adminStats.failedScans, 1);
    assert.equal(adminStats.legacyUnownedScans, 1);
    assert.equal(adminStats.totalFindings, 4);
    // Ensure aggregate endpoint leaks zero scan IDs or project names
    assert.equal(adminStatsText.includes('UserA-Prod-VPC'), false);
    assert.equal(adminStatsText.includes('UserB-Isolated-App'), false);
    assert.equal(adminStatsText.includes(scanA.scan.id), false);

    // 7. Expired session returns 401 and isolates data cleanly
    const shortApp = createApp({ repo, sessionTtlMs: 30 });
    const shortServer = http.createServer(shortApp);
    await new Promise<void>((resolve) => shortServer.listen(0, '127.0.0.1', resolve));
    const shortBase = `http://127.0.0.1:${(shortServer.address() as { port: number }).port}`;
    try {
      const { cookie: shortCookie } = await createGuestCookie(shortBase);
      await new Promise((r) => setTimeout(r, 60));
      const expiredRes = await fetch(`${shortBase}/api/scans`, { headers: { Cookie: shortCookie } });
      assert.equal(expiredRes.status, 401);
    } finally {
      await new Promise<void>((resolve) => shortServer.close(() => resolve()));
    }
  } finally {
    if (prevScannerUrl !== undefined) process.env.SCANNER_API_URL = prevScannerUrl;
    else delete process.env.SCANNER_API_URL;
    if (prevScannerToken !== undefined) process.env.SCANNER_API_TOKEN = prevScannerToken;
    else delete process.env.SCANNER_API_TOKEN;
    if (prevAdminToken !== undefined) process.env.ADMIN_API_TOKEN = prevAdminToken;
    else delete process.env.ADMIN_API_TOKEN;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => mockScanner.close(() => resolve()));
  }
});
