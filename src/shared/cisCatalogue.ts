import type { CisBenchmarkVersion, CisMappingEntry, CisResolution } from './types.js';

/**
 * Version-controlled CIS AWS Foundations Benchmark mapping catalogue.
 * Only verified mappings carry verificationStatus === 'verified'.
 * Controls whose exact numbering shifted or lack direct 1:1 coverage are marked 'needs_review'
 * or fall back to "No verified CIS mapping".
 */
export const CIS_BENCHMARK_VERSIONS: Array<{
  version: CisBenchmarkVersion;
  label: string;
  releaseNotes: string;
  benchmarkUrl: string;
}> = [
  {
    version: 'v1.5.0',
    label: 'CIS AWS Foundations Benchmark v1.5.0',
    releaseNotes: 'Includes direct Section 2 storage/database controls (2.1.5, 2.2.1, 2.3.1) and Section 5 networking controls.',
    benchmarkUrl: 'https://www.cisecurity.org/benchmark/amazon_web_services',
  },
  {
    version: 'v3.0.0',
    label: 'CIS AWS Foundations Benchmark v3.0.0',
    releaseNotes: 'Reorganized Section 2 & Section 5 controls; splits IPv4 (5.2) and IPv6 (5.3) remote admin ingress restrictions.',
    benchmarkUrl: 'https://www.cisecurity.org/benchmark/amazon_web_services',
  },
];

export const CIS_MAPPING_CATALOGUE: CisMappingEntry[] = [
  // --- v1.5.0 Mappings ---
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_1',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_62',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV2_AWS_40',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_63',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'needs_review',
    notes: 'Covers wildcard IAM Action "*"; verify whether Resource is also "*".',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_49',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'needs_review',
    notes: 'Covers wildcard IAM actions on resources; verify whether policy grants full *:* vs scoped service actions.',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_40',
    controlId: '1.15',
    controlTitle: 'Ensure IAM Users Receive Permissions Only Through Groups',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-2',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV2_AWS_6',
    controlId: '2.1.5',
    controlTitle: 'Ensure that S3 Buckets are configured with Block Public Access (bucket settings)',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-8',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_20',
    controlId: '2.1.5',
    controlTitle: 'Ensure that S3 Buckets are configured with Block Public Access (bucket settings)',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-8',
    verificationStatus: 'needs_review',
    notes: 'Public ACLs violate public access intent; verify alongside aws_s3_bucket_public_access_block.',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_3',
    controlId: '2.2.1',
    controlTitle: 'Ensure EBS Volume Encryption is Enabled in all Regions',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-7',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_16',
    controlId: '2.3.1',
    controlTitle: 'Ensure that encryption is enabled for RDS Instances',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-3',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_24',
    controlId: '5.2',
    controlTitle: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_25',
    controlId: '5.2',
    controlTitle: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v1.5.0',
    checkId: 'CKV_AWS_260',
    controlId: '5.2',
    controlTitle: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'needs_review',
    notes: 'General ingress from 0.0.0.0/0 to port 80/any; review if non-admin public web ingress is intentional.',
  },

  // --- v3.0.0 Mappings ---
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_1',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_62',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV2_AWS_40',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_63',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'needs_review',
    notes: 'Covers wildcard IAM Action "*"; verify whether Resource is also "*".',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_49',
    controlId: '1.16',
    controlTitle: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1',
    verificationStatus: 'needs_review',
    notes: 'Covers wildcard IAM actions; confirm whether policy equates to full administrative privileges.',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_40',
    controlId: '1.15',
    controlTitle: 'Ensure IAM Users Receive Permissions Only Through Groups',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-2',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV2_AWS_6',
    controlId: '2.1.4',
    controlTitle: 'Ensure that S3 Buckets are configured with Block Public Access (bucket settings)',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-8',
    verificationStatus: 'needs_review',
    notes: 'Control numbering shifted in v3.0.0 Section 2; verify against account-level vs bucket-level S3 block policy.',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_3',
    controlId: '2.2.1',
    controlTitle: 'Ensure EBS Volume Encryption is Enabled in all Regions',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-7',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_16',
    controlId: '2.3.1',
    controlTitle: 'Ensure that encryption is enabled for RDS Instances',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-3',
    verificationStatus: 'needs_review',
    notes: 'RDS storage encryption control shifted in v3.0.0; requires benchmark cross-reference verification.',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_24',
    controlId: '5.2',
    controlTitle: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_25',
    controlId: '5.2',
    controlTitle: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'verified',
  },
  {
    framework: 'CIS AWS Foundations Benchmark',
    version: 'v3.0.0',
    checkId: 'CKV_AWS_277',
    controlId: '5.3',
    controlTitle: 'Ensure no security groups allow ingress from ::/0 to remote server administration ports',
    sourceUrl: 'https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19',
    verificationStatus: 'needs_review',
    notes: 'IPv6 remote admin ingress check; verify IPv6 CIDR blocks on security group rules.',
  },
];

/**
 * Deterministic CIS lookup. Never invents a control ID.
 * Returns "No verified CIS mapping" when no verified or reviewable entry exists.
 */
export function resolveCisMapping(
  checkId: string,
  version: CisBenchmarkVersion
): CisResolution {
  const normalized = checkId.trim().toUpperCase();
  const entry = CIS_MAPPING_CATALOGUE.find(
    (item) => item.version === version && item.checkId.toUpperCase() === normalized
  );

  if (!entry) {
    return {
      mapped: false,
      framework: 'CIS AWS Foundations Benchmark',
      version,
      controlId: null,
      controlTitle: null,
      sourceUrl: null,
      verificationStatus: 'unmapped',
      displayLabel: 'No verified CIS mapping',
    };
  }

  return {
    mapped: true,
    framework: entry.framework,
    version: entry.version,
    controlId: entry.controlId,
    controlTitle: entry.controlTitle,
    sourceUrl: entry.sourceUrl,
    verificationStatus: entry.verificationStatus,
    displayLabel:
      entry.verificationStatus === 'verified'
        ? `CIS ${entry.version} Control ${entry.controlId}`
        : `CIS ${entry.version} Control ${entry.controlId} (Needs Review)`,
  };
}
