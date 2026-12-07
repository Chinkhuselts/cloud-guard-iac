import AdmZip from 'adm-zip';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const MAX_UPLOAD_FILES = 50;
export const MAX_SINGLE_FILE_BYTES = 1 * 1024 * 1024; // 1 MB
export const MAX_TOTAL_UNCOMPRESSED_BYTES = 5 * 1024 * 1024; // 5 MB

export interface ValidatedTerraformFile {
  path: string;
  content: string;
}

export class UploadValidationError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'UploadValidationError';
    this.statusCode = statusCode;
  }
}

export function isAllowedTerraformFilename(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return lower.endsWith('.tf') || lower.endsWith('.tf.json');
}

export function sanitizeAndConfinePath(baseDir: string, rawPath: string): string {
  const normalizedInput = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalizedInput || normalizedInput.includes('\0')) {
    throw new UploadValidationError(`Invalid file path rejected: "${rawPath}"`);
  }

  // Reject Windows drive letters or relative traversal segments
  if (/^[a-zA-Z]:/.test(normalizedInput)) {
    throw new UploadValidationError(`Absolute drive path rejected: "${rawPath}"`);
  }

  const segments = normalizedInput.split('/').filter(Boolean);
  if (segments.length === 0 || segments.some((seg) => seg === '.' || seg === '..')) {
    throw new UploadValidationError(`Path traversal attempt rejected: "${rawPath}"`);
  }

  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, ...segments);

  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new UploadValidationError(`Path escapes sandbox boundary: "${rawPath}"`);
  }

  return resolvedTarget;
}

/**
 * Validates pasted HCL code and/or uploaded .tf, .tf.json, or .zip archives inside
 * a temporary sandbox directory and guarantees cleanup before returning.
 */
export function extractAndValidateUploads(params: {
  hclCode?: string;
  uploadedFiles?: Array<{ originalname: string; buffer: Buffer; size: number }>;
}): ValidatedTerraformFile[] {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloudguard_upload_'));
  const collected: ValidatedTerraformFile[] = [];
  let totalBytes = 0;

  try {
    if (params.hclCode && params.hclCode.trim().length > 0) {
      const hclBytes = Buffer.byteLength(params.hclCode, 'utf8');
      if (hclBytes > MAX_SINGLE_FILE_BYTES) {
        throw new UploadValidationError('Pasted Terraform HCL exceeds 1 MB limit.');
      }
      totalBytes += hclBytes;
      const target = sanitizeAndConfinePath(tmpDir, 'main.tf');
      fs.writeFileSync(target, params.hclCode, 'utf8');
      collected.push({ path: 'main.tf', content: params.hclCode });
    }

    for (const file of params.uploadedFiles ?? []) {
      const lowerName = file.originalname.toLowerCase();

      if (file.size > MAX_TOTAL_UNCOMPRESSED_BYTES) {
        throw new UploadValidationError(`Uploaded file "${file.originalname}" exceeds 5 MB limit.`);
      }

      if (lowerName.endsWith('.zip')) {
        let zip: AdmZip;
        try {
          zip = new AdmZip(file.buffer);
        } catch {
          throw new UploadValidationError(`Invalid or corrupted ZIP archive: "${file.originalname}"`);
        }

        const entries = zip.getEntries();
        for (const entry of entries) {
          if (entry.isDirectory) continue;

          // Ignore macOS resource fork metadata folders safely
          if (entry.entryName.startsWith('__MACOSX/')) continue;

          // Validate path traversal on EVERY zip entry before touching content
          const targetPath = sanitizeAndConfinePath(tmpDir, entry.entryName);

          const baseName = path.basename(entry.entryName);
          if (!isAllowedTerraformFilename(baseName)) {
            throw new UploadValidationError(
              `Unsupported file "${entry.entryName}" in ZIP archive. Only .tf and .tf.json files are supported in AWS Terraform v1.`
            );
          }

          if (collected.length >= MAX_UPLOAD_FILES) {
            throw new UploadValidationError(`Archive exceeds maximum of ${MAX_UPLOAD_FILES} Terraform files.`);
          }

          const rawBuf = entry.getData();
          if (rawBuf.byteLength > MAX_SINGLE_FILE_BYTES) {
            throw new UploadValidationError(`Extracted file "${entry.entryName}" exceeds 1 MB limit.`);
          }

          totalBytes += rawBuf.byteLength;
          if (totalBytes > MAX_TOTAL_UNCOMPRESSED_BYTES) {
            throw new UploadValidationError('Total extracted configuration size exceeds 5 MB limit.');
          }

          fs.mkdirSync(path.dirname(targetPath), { recursive: true });
          const content = rawBuf.toString('utf8');
          fs.writeFileSync(targetPath, content, 'utf8');

          const relPath = path.relative(tmpDir, targetPath).replace(/\\/g, '/');
          collected.push({ path: relPath, content });
        }
      } else if (isAllowedTerraformFilename(file.originalname)) {
        if (collected.length >= MAX_UPLOAD_FILES) {
          throw new UploadValidationError(`Maximum of ${MAX_UPLOAD_FILES} Terraform files allowed.`);
        }
        if (file.size > MAX_SINGLE_FILE_BYTES) {
          throw new UploadValidationError(`File "${file.originalname}" exceeds 1 MB limit.`);
        }
        totalBytes += file.size;
        if (totalBytes > MAX_TOTAL_UNCOMPRESSED_BYTES) {
          throw new UploadValidationError('Total uploaded configuration size exceeds 5 MB limit.');
        }

        const safeName = path.basename(file.originalname);
        const targetPath = sanitizeAndConfinePath(tmpDir, safeName);
        const content = file.buffer.toString('utf8');
        fs.writeFileSync(targetPath, content, 'utf8');
        const relPath = path.relative(tmpDir, targetPath).replace(/\\/g, '/');
        collected.push({ path: relPath, content });
      } else {
        throw new UploadValidationError(
          `Unsupported file type "${file.originalname}". Allowed extensions: .tf, .tf.json, .zip.`
        );
      }
    }

    if (collected.length === 0) {
      throw new UploadValidationError('No Terraform (.tf or .tf.json) configuration provided.');
    }

    return collected;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
