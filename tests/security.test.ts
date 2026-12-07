import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import AdmZip from 'adm-zip';

import { resolveCisMapping } from '../src/shared/cisCatalogue.ts';
import { createApp } from '../src/server/app.ts';
import { createDatabase, ScanRepository } from '../src/server/db.ts';
import { analyzeFindingWithGemini, validateGeminiAnalysisJson } from '../src/server/geminiAnalyst.ts';
import { redactSecrets } from '../src/server/redactor.ts';
import { resolveDeterministicSeverity, ScannerResponseSchema } from '../src/server/scannerClient.ts';
import { extractAndValidateUploads, sanitizeAndConfinePath, UploadValidationError } from '../src/server/uploadGuard.ts';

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
    const form = new FormData();
    form.append('projectName', 'Offline Test');
    form.append('cisVersion', 'v1.5.0');
    form.append('hclCode', 'resource "aws_s3_bucket" "b" { bucket = "test" }');

    const offlineRes = await fetch(`${baseUrl}/api/scans`, { method: 'POST', body: form });
    assert.equal(offlineRes.status, 503);
    const offlineJson = (await offlineRes.json()) as { scannerUnavailable?: boolean };
    assert.equal(offlineJson.scannerUnavailable, true);
    assert.equal(repo.listScans().length, 0);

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
      const form2 = new FormData();
      form2.append('projectName', 'Malformed HCL Test');
      form2.append('cisVersion', 'v1.5.0');
      form2.append('hclCode', 'resource "aws_s3_bucket" {');

      const scanRes = await fetch(`${baseUrl}/api/scans`, { method: 'POST', body: form2 });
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
      const prodScan = await fetch(`http://127.0.0.1:${port}/api/scans`, { method: 'POST', body: prodForm });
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

      process.env.SCANNER_API_TOKEN = 'wrong-scan-token';
      const badScanForm = new FormData();
      badScanForm.append('projectName', 'Auth Reject Scan');
      badScanForm.append('cisVersion', 'v1.5.0');
      badScanForm.append('hclCode', 'resource "aws_s3_bucket" "b" {}');
      const badScanRes = await fetch(`http://127.0.0.1:${port}/api/scans`, { method: 'POST', body: badScanForm });
      assert.equal(badScanRes.status, 503);

      process.env.SCANNER_API_TOKEN = expectedToken;
      const okScanForm = new FormData();
      okScanForm.append('projectName', 'Auth Accept Scan');
      okScanForm.append('cisVersion', 'v1.5.0');
      okScanForm.append('hclCode', 'resource "aws_s3_bucket" "b" {}');
      const okScanRes = await fetch(`http://127.0.0.1:${port}/api/scans`, { method: 'POST', body: okScanForm });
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
