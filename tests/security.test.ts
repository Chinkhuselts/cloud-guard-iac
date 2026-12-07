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

test('Unmatched /api routes return 404 JSON and /api/health rejects non-Checkov services', async () => {
  const db = createDatabase(':memory:');
  const repo = new ScanRepository(db);
  const app = createApp({ repo });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  // Fake non-scanner service returning {"status":"healthy"}
  const nonScanner = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'healthy' }));
  });
  await new Promise<void>((resolve) => nonScanner.listen(0, '127.0.0.1', resolve));
  const nonScannerPort = (nonScanner.address() as { port: number }).port;

  const prevUrl = process.env.SCANNER_API_URL;
  process.env.SCANNER_API_URL = `http://127.0.0.1:${nonScannerPort}`;

  try {
    const nf = await fetch(`http://127.0.0.1:${port}/api/does-not-exist`);
    assert.equal(nf.status, 404);
    const nfJson = (await nf.json()) as { error: string };
    assert.equal(nfJson.error, 'API endpoint not found.');

    const health = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.equal(health.status, 200);
    const hJson = (await health.json()) as { scanner: { status: string; error: string } };
    assert.equal(hJson.scanner.status, 'offline');
    assert.match(hJson.scanner.error, /not the CloudGuard Checkov FastAPI service/i);
  } finally {
    if (prevUrl !== undefined) process.env.SCANNER_API_URL = prevUrl;
    else delete process.env.SCANNER_API_URL;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => nonScanner.close(() => resolve()));
  }
});
