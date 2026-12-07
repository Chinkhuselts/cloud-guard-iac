import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolveCisMapping } from '../shared/cisCatalogue.ts';
import type {
  CisBenchmarkVersion,
  FindingRecord,
  PassedCheckRecord,
  ScanIssueRecord,
  ScanRecord,
} from '../shared/types.ts';
import type { ScanRepository } from './db.ts';
import { resolveDeterministicSeverity } from './scannerClient.ts';

export function buildDemoScanData(cisVersion: CisBenchmarkVersion = 'v1.5.0'): {
  scan: ScanRecord;
  findings: FindingRecord[];
  passedChecks: PassedCheckRecord[];
  issues: ScanIssueRecord[];
} {
  const scanId = `demo-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();

  const fixturePath = path.resolve(process.cwd(), 'fixtures/insecure-aws/main.tf');
  const fixtureLines = fs.existsSync(fixturePath)
    ? fs.readFileSync(fixturePath, 'utf8').split(/\r?\n/)
    : [];

  const sliceLines = (start: number, end: number): string | null => {
    if (!fixtureLines.length) return null;
    const out: string[] = [];
    for (let i = Math.max(1, start); i <= Math.min(fixtureLines.length, end); i += 1) {
      out.push(`${i}: ${fixtureLines[i - 1]}`);
    }
    return out.join('\n');
  };

  const demoSpecs: Array<{
    checkId: string;
    checkName: string;
    resourceType: string;
    resourceId: string;
    startLine: number;
    endLine: number;
    guideline: string;
  }> = [
    {
      checkId: 'CKV_AWS_24',
      checkName: 'Ensure no security groups allow ingress from 0.0.0.0:0 to port 22',
      resourceType: 'aws_security_group',
      resourceId: 'aws_security_group.bastion_exposed',
      startLine: 18,
      endLine: 44,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-networking-policies/networking-1-port-security',
    },
    {
      checkId: 'CKV_AWS_25',
      checkName: 'Ensure no security groups allow ingress from 0.0.0.0:0 to port 3389',
      resourceType: 'aws_security_group',
      resourceId: 'aws_security_group.bastion_exposed',
      startLine: 18,
      endLine: 44,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-networking-policies/networking-2',
    },
    {
      checkId: 'CKV2_AWS_6',
      checkName: 'Ensure that S3 bucket has a Public Access block',
      resourceType: 'aws_s3_bucket',
      resourceId: 'aws_s3_bucket.public_data_lake',
      startLine: 47,
      endLine: 49,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-networking-policies/s3-bucket-should-have-public-access-blocks-defaults-to-false-if-the-public-access-block-is-not-attached',
    },
    {
      checkId: 'CKV_AWS_19',
      checkName: 'Ensure all data stored in the S3 bucket is securely encrypted at rest',
      resourceType: 'aws_s3_bucket',
      resourceId: 'aws_s3_bucket.public_data_lake',
      startLine: 47,
      endLine: 49,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-s3-policies/s3-14-data-encrypted-at-rest',
    },
    {
      checkId: 'CKV_AWS_17',
      checkName: 'Ensure all data stored in RDS is not publicly accessible',
      resourceType: 'aws_db_instance',
      resourceId: 'aws_db_instance.legacy_postgres',
      startLine: 52,
      endLine: 64,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-networking-policies/networking-10-rds-publicly-accessible',
    },
    {
      checkId: 'CKV_AWS_16',
      checkName: 'Ensure all data stored in the RDS is securely encrypted at rest',
      resourceType: 'aws_db_instance',
      resourceId: 'aws_db_instance.legacy_postgres',
      startLine: 52,
      endLine: 64,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-general-policies/general-4',
    },
    {
      checkId: 'CKV_AWS_3',
      checkName: 'Ensure all data stored in the EBS is securely encrypted',
      resourceType: 'aws_ebs_volume',
      resourceId: 'aws_ebs_volume.app_scratch',
      startLine: 67,
      endLine: 71,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-general-policies/general-3-encrypt-ebs-volume',
    },
    {
      checkId: 'CKV_AWS_1',
      checkName: 'Ensure IAM policies that allow full "*-*" administrative privileges are not created',
      resourceType: 'aws_iam_policy',
      resourceId: 'aws_iam_policy.overprivileged_ci',
      startLine: 74,
      endLine: 88,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-iam-policies/iam-1',
    },
    {
      checkId: 'CKV_AWS_158',
      checkName: 'Ensure that CloudWatch Log Group is encrypted by KMS',
      resourceType: 'aws_cloudwatch_log_group',
      resourceId: 'aws_cloudwatch_log_group.app_logs',
      startLine: 91,
      endLine: 94,
      guideline: 'https://docs.prismacloud.io/en/enterprise-edition/policy-reference/aws-policies/aws-logging-policies/bc-aws-logging-22',
    },
  ];

  const severitySummary = { critical: 0, high: 0, medium: 0, low: 0 };
  let cisMappedCount = 0;

  const findings: FindingRecord[] = demoSpecs.map((spec, idx) => {
    const { severity, source } = resolveDeterministicSeverity(null, spec.checkId);
    if (severity === 'CRITICAL') severitySummary.critical += 1;
    else if (severity === 'HIGH') severitySummary.high += 1;
    else if (severity === 'MEDIUM') severitySummary.medium += 1;
    else if (severity === 'LOW') severitySummary.low += 1;

    const cis = resolveCisMapping(spec.checkId, cisVersion);
    if (cis.controlId) cisMappedCount += 1;

    return {
      id: `${scanId}-f-${idx + 1}`,
      scanId,
      projectName: 'Demo: AWS Insecure Baseline',
      checkId: spec.checkId,
      checkName: spec.checkName,
      resourceType: spec.resourceType,
      resourceId: spec.resourceId,
      filePath: 'fixtures/insecure-aws/main.tf',
      startLine: spec.startLine,
      endLine: spec.endLine,
      severity,
      severitySource: source,
      scanStatus: 'FAILED',
      remediationGuidance: spec.guideline,
      evidenceSnippet: sliceLines(spec.startLine, spec.endLine),
      cisControlId: cis.controlId,
      cisControlTitle: cis.controlTitle,
      cisSourceUrl: cis.sourceUrl,
      cisVerificationStatus: cis.verificationStatus,
      cisVersion,
      workflowStatus: idx === 6 ? 'In Progress' : 'Open',
      remediationNotes:
        idx === 6
          ? 'Demonstration note: Assigned to platform engineering to attach KMS CMK.'
          : '',
      updatedAt: now,
      createdAt: now,
    };
  });

  const passedChecks: PassedCheckRecord[] = [
    {
      id: `${scanId}-p-1`,
      scanId,
      checkId: 'CKV_AWS_23',
      checkName: 'Ensure every security groups rule has a description',
      resourceType: 'aws_security_group',
      resourceId: 'aws_security_group.bastion_exposed',
      filePath: 'fixtures/insecure-aws/main.tf',
      startLine: 18,
      endLine: 44,
    },
  ];

  const scan: ScanRecord = {
    id: scanId,
    projectName: 'Demo: AWS Insecure Baseline',
    provider: 'aws',
    format: 'terraform',
    cisBenchmarkVersion: cisVersion,
    scannerVersion: 'demo-reference (not live Checkov)',
    scanStatus: 'completed',
    fileCount: 1,
    passedCount: passedChecks.length,
    failedCount: findings.length,
    parsingErrorCount: 0,
    unsupportedCount: 0,
    cisMappedCount,
    severitySummary,
    isDemo: true,
    createdAt: now,
  };

  return { scan, findings, passedChecks, issues: [] };
}

export function loadDemoScanIntoRepo(
  repo: ScanRepository,
  ownerId: string,
  cisVersion: CisBenchmarkVersion = 'v1.5.0'
): ScanRecord {
  const data = buildDemoScanData(cisVersion);
  repo.saveScanResult({ ownerId, ...data });
  return data.scan;
}
