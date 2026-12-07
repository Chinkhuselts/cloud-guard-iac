import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  FolderArchive,
  Play,
  ServerCrash,
  Upload,
  X,
} from 'lucide-react';
import { useState, type ChangeEvent, type FormEvent } from 'react';
import { SeverityIndicator } from '../components/SeverityBadge.js';
import { TerraformCodeBlock } from '../components/TerraformCodeBlock.js';
import { api } from '../lib/api.js';
import type {
  CisBenchmarkVersion,
  HealthResponse,
  ScanDetailResponse,
} from '../shared/types.js';

const ALLOWED_EXTENSIONS = ['.tf', '.tf.json', '.zip'];

export function NewScanView({
  cisVersion,
  onCisVersionChange,
  health,
  onScanComplete,
  onSelectFinding,
  onLoadDemo,
}: {
  cisVersion: CisBenchmarkVersion;
  onCisVersionChange: (v: CisBenchmarkVersion) => void;
  health: HealthResponse | null;
  onScanComplete: (result: ScanDetailResponse) => void;
  onSelectFinding: (findingId: string) => void;
  onLoadDemo: () => void;
}) {
  const [projectName, setProjectName] = useState('');
  const [hclCode, setHclCode] = useState('');
  const [files, setFiles] = useState<File[]>([]);
  const [editorTab, setEditorTab] = useState<'edit' | 'preview'>('edit');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scannerOfflineError, setScannerOfflineError] = useState(false);
  const [scanResult, setScanResult] = useState<ScanDetailResponse | null>(null);
  const [resultTab, setResultTab] = useState<'failed' | 'passed' | 'issues'>('failed');

  const handleLoadFixture = async (fixtureName: 'insecure-aws' | 'secure-aws') => {
    setError(null);
    try {
      const data = await api.getFixture(fixtureName);
      setHclCode(data.content);
      if (!projectName.trim()) {
        setProjectName(
          fixtureName === 'insecure-aws' ? 'AWS Insecure Baseline Review' : 'AWS Hardened Baseline Review'
        );
      }
      setEditorTab('edit');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Terraform fixture.');
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    setError(null);
    const selected = Array.from(e.target.files ?? []);
    const valid: File[] = [];
    for (const f of selected) {
      const lower = f.name.toLowerCase();
      if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
        setError(`Unsupported file "${f.name}". Allowed types: .tf, .tf.json, .zip`);
        return;
      }
      if (f.size > 5 * 1024 * 1024) {
        setError(`File "${f.name}" exceeds the 5 MB upload limit.`);
        return;
      }
      valid.push(f);
    }
    setFiles((prev) => [...prev, ...valid]);
    e.target.value = '';
  };

  const handleRemoveFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setScannerOfflineError(false);

    if (!projectName.trim()) {
      setError('Please enter a project name before running a scan.');
      return;
    }

    if (!hclCode.trim() && files.length === 0) {
      setError('Paste AWS Terraform HCL code or upload .tf / .tf.json / .zip files.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.runScan({
        projectName: projectName.trim(),
        cisVersion,
        hclCode: hclCode.trim() ? hclCode : undefined,
        files,
      });
      setScanResult(res);
      setResultTab(res.issues.length > 0 && res.findings.length === 0 ? 'issues' : 'failed');
      onScanComplete(res);
    } catch (err) {
      const typedErr = err as Error & { scannerUnavailable?: boolean };
      setError(typedErr.message);
      setScannerOfflineError(Boolean(typedErr.scannerUnavailable));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {health && health.scanner.status === 'offline' && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <ServerCrash className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-xs text-amber-950 space-y-1">
              <div className="font-semibold text-sm">
                {health.scanner.healthState === 'auth_failed'
                  ? 'Checkov scanner authentication failed'
                  : health.scanner.healthState === 'not_configured'
                  ? 'Checkov scanner URL not configured'
                  : 'Checkov scanner service unreachable'}
              </div>
              <p className="text-amber-900">
                {health.scanner.error ?? `Unable to reach ${health.scanner.scannerUrlLabel}.`} Configure <code className="font-mono">SCANNER_API_URL</code> (and <code className="font-mono">SCANNER_API_TOKEN</code> if enabled) on the backend, or load a clearly labeled Demonstration Data scan to inspect the UI workflow.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onLoadDemo}
            className="px-3.5 py-2 text-xs font-medium text-amber-950 bg-white border border-amber-300 hover:bg-amber-100 rounded-md whitespace-nowrap shrink-0"
          >
            Load Demonstration Data
          </button>
        </div>
      )}

      <form onSubmit={handleSubmit} className="bg-white border border-slate-200 rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">AWS Terraform Configuration Scan</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Scope: AWS Terraform (.tf, .tf.json, .zip) · Uploaded configurations are scanned ephemerally and not stored on disk
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleLoadFixture('insecure-aws')}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-50 border border-slate-200 hover:bg-slate-100 rounded-md whitespace-nowrap"
            >
              Load Insecure AWS Example
            </button>
            <button
              type="button"
              onClick={() => handleLoadFixture('secure-aws')}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-50 border border-slate-200 hover:bg-slate-100 rounded-md whitespace-nowrap"
            >
              Load Secure AWS Example
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2">
            <label htmlFor="project-name" className="block text-xs font-medium text-slate-700 mb-1.5">
              Project Name <span className="text-red-600">*</span>
            </label>
            <input
              id="project-name"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="e.g. prod-vpc-networking"
              maxLength={120}
              className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#2563EB] focus:border-[#2563EB]"
            />
          </div>

          <div>
            <label htmlFor="cis-version" className="block text-xs font-medium text-slate-700 mb-1.5">
              CIS AWS Foundations Version
            </label>
            <select
              id="cis-version"
              value={cisVersion}
              onChange={(e) => onCisVersionChange(e.target.value as CisBenchmarkVersion)}
              className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
            >
              <option value="v1.5.0">CIS AWS v1.5.0</option>
              <option value="v3.0.0">CIS AWS v3.0.0</option>
            </select>
          </div>
        </div>

        {/* HCL Editor */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label htmlFor="hcl-editor" className="text-xs font-medium text-slate-700">
              Terraform HCL Editor
            </label>
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setEditorTab('edit')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors ${
                  editorTab === 'edit' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Edit HCL
              </button>
              <button
                type="button"
                onClick={() => setEditorTab('preview')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors ${
                  editorTab === 'preview' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Syntax Highlighted Preview
              </button>
            </div>
          </div>

          {editorTab === 'edit' ? (
            <textarea
              id="hcl-editor"
              value={hclCode}
              onChange={(e) => setHclCode(e.target.value)}
              rows={13}
              spellCheck={false}
              placeholder={'# Paste AWS Terraform HCL configuration here...\nresource "aws_s3_bucket" "example" {\n  bucket = "my-app-bucket"\n}'}
              className="w-full p-3.5 text-xs font-mono leading-5 bg-[#0F172A] text-slate-100 border border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
            />
          ) : (
            <TerraformCodeBlock
              code={hclCode || '# No Terraform HCL entered yet'}
              title="main.tf (Syntax Highlighted Preview)"
            />
          )}
        </div>

        {/* File / ZIP Upload */}
        <div className="space-y-2.5">
          <div className="text-xs font-medium text-slate-700">
            Upload Terraform Files or ZIP Archive (.tf, .tf.json, .zip · max 5 MB)
          </div>
          <label className="flex flex-col items-center justify-center border border-dashed border-slate-300 rounded-lg p-5 bg-slate-50/70 hover:bg-slate-50 cursor-pointer transition-colors">
            <Upload className="w-5 h-5 text-slate-500 mb-1.5" aria-hidden="true" />
            <span className="text-xs font-medium text-slate-700">
              Select <code className="font-mono">.tf</code>, <code className="font-mono">.tf.json</code>, or <code className="font-mono">.zip</code> files
            </span>
            <span className="text-[11px] text-slate-500 mt-0.5">
              ZIP archives are checked for path traversal and unsupported file types before scanning
            </span>
            <input
              type="file"
              multiple
              accept=".tf,.json,.zip"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>

          {files.length > 0 && (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-md bg-white">
              {files.map((file, idx) => (
                <div key={`${file.name}-${idx}`} className="flex items-center justify-between px-3 py-2 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    {file.name.toLowerCase().endsWith('.zip') ? (
                      <FolderArchive className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
                    ) : (
                      <FileCode2 className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
                    )}
                    <span className="font-mono text-slate-800 truncate">{file.name}</span>
                    <span className="text-slate-400 font-mono tabular-nums">
                      ({(file.size / 1024).toFixed(1)} KB)
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleRemoveFile(idx)}
                    className="p-1 text-slate-400 hover:text-red-600 rounded"
                    aria-label={`Remove ${file.name}`}
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {error && (
          <div className="p-3.5 rounded-md bg-red-50 border border-red-200 text-xs text-red-900 space-y-1">
            <div className="flex items-center gap-2 font-semibold">
              <AlertCircle className="w-4 h-4 shrink-0 text-red-600" aria-hidden="true" />
              <span>{scannerOfflineError ? 'Scanner Service Unavailable' : 'Scan Validation Error'}</span>
            </div>
            <p className="text-red-800">{error}</p>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-100">
          <div className="text-xs text-slate-500">
            Deterministic engine: Python FastAPI + Checkov · No AWS credentials required
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-slate-300 rounded-md transition-colors whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{submitting ? 'Running Checkov Scan...' : 'Run Deterministic Scan'}</span>
          </button>
        </div>
      </form>

      {/* Live Scan Results Panel */}
      {scanResult && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Scan Result: {scanResult.scan.projectName}
              </h3>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                Checkov {scanResult.scan.scannerVersion} · {scanResult.scan.fileCount} files · {scanResult.scan.cisBenchmarkVersion}
              </div>
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setResultTab('failed')}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  resultTab === 'failed' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Failed Findings ({scanResult.findings.length})
              </button>
              <button
                type="button"
                onClick={() => setResultTab('passed')}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  resultTab === 'passed' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Passed Checks ({scanResult.passedChecks.length})
              </button>
              <button
                type="button"
                onClick={() => setResultTab('issues')}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  resultTab === 'issues' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Parsing & Unsupported ({scanResult.issues.length})
              </button>
            </div>
          </div>

          {resultTab === 'failed' && (
            <div className="overflow-x-auto">
              {scanResult.findings.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  Zero failed checks reported by Checkov. Verify any parsing/unsupported warnings separately.
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                      <th className="py-2.5 px-4">Severity</th>
                      <th className="py-2.5 px-4">Check ID</th>
                      <th className="py-2.5 px-4">Finding</th>
                      <th className="py-2.5 px-4">Resource</th>
                      <th className="py-2.5 px-4">File &amp; Line</th>
                      <th className="py-2.5 px-4">CIS Mapping</th>
                      <th className="py-2.5 px-4 text-right">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {scanResult.findings.map((f) => (
                      <tr key={f.id} className="hover:bg-slate-50">
                        <td className="py-3 px-4">
                          <SeverityIndicator severity={f.severity} />
                        </td>
                        <td className="py-3 px-4 font-mono font-medium text-slate-800 whitespace-nowrap">
                          {f.checkId}
                        </td>
                        <td className="py-3 px-4 text-slate-800 max-w-xs">{f.checkName}</td>
                        <td className="py-3 px-4 font-mono text-slate-600">{f.resourceId}</td>
                        <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                          {f.filePath}{f.startLine ? `:${f.startLine}${f.endLine ? `-${f.endLine}` : ''}` : ''}
                        </td>
                        <td className="py-3 px-4 text-slate-600 whitespace-nowrap">
                          {f.cisControlId
                            ? `${f.cisVersion} ${f.cisControlId}${f.cisVerificationStatus === 'needs_review' ? ' (Needs review)' : ''}`
                            : 'No verified CIS mapping'}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => onSelectFinding(f.id)}
                            className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8] whitespace-nowrap"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {resultTab === 'passed' && (
            <div className="divide-y divide-slate-100">
              {scanResult.passedChecks.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  No passed checks recorded in this scan.
                </div>
              ) : (
                scanResult.passedChecks.map((p) => (
                  <div key={p.id} className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2.5">
                      <CheckCircle2 className="w-4 h-4 text-[#16A34A] shrink-0" aria-hidden="true" />
                      <span className="font-mono font-medium text-slate-800">{p.checkId}</span>
                      <span className="text-slate-700">{p.checkName}</span>
                    </div>
                    <span className="font-mono text-slate-500">
                      {p.resourceId} · {p.filePath}
                      {p.startLine ? `:${p.startLine}` : ''}
                    </span>
                  </div>
                ))
              )}
            </div>
          )}

          {resultTab === 'issues' && (
            <div className="divide-y divide-slate-100">
              {scanResult.issues.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  No parsing errors or unsupported resources encountered.
                </div>
              ) : (
                scanResult.issues.map((issue) => (
                  <div key={issue.id} className="px-5 py-3.5 flex items-start gap-3 text-xs bg-amber-50/40">
                    <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
                    <div className="space-y-0.5">
                      <div className="font-medium text-slate-900">
                        {issue.issueType} · <span className="font-mono">{issue.filePath}</span>
                        {issue.resourceType ? ` (${issue.resourceType})` : ''}
                      </div>
                      <p className="text-slate-700">{issue.message}</p>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
