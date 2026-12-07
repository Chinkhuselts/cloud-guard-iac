import { Download, Printer } from 'lucide-react';
import { useEffect, useState } from 'react';
import { SeverityIndicator, WorkflowStatusIndicator } from '../components/SeverityBadge.js';
import { api } from '../lib/api.js';
import type { ScanDetailResponse, ScanRecord } from '../shared/types.js';

export function ReportsView({ scans }: { scans: ScanRecord[] }) {
  const [selectedScanId, setSelectedScanId] = useState<string>(scans[0]?.id ?? '');
  const [detail, setDetail] = useState<ScanDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!selectedScanId && scans.length > 0) {
      setSelectedScanId(scans[0].id);
    }
  }, [scans, selectedScanId]);

  useEffect(() => {
    if (!selectedScanId) {
      setDetail(null);
      return;
    }
    setLoading(true);
    api
      .getScanDetail(selectedScanId)
      .then((res) => setDetail(res))
      .finally(() => setLoading(false));
  }, [selectedScanId]);

  if (scans.length === 0) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-10 text-center text-xs text-slate-500">
        No scans available yet. Complete a Terraform scan to generate CSV, JSON, or printable security assessment reports.
      </div>
    );
  }

  const resolvedCount =
    detail?.findings.filter((f) => f.workflowStatus === 'Resolved').length ?? 0;
  const totalFindings = detail?.findings.length ?? 0;
  const remediationPct = totalFindings > 0 ? Math.round((resolvedCount / totalFindings) * 100) : 100;

  return (
    <div className="space-y-6">
      {/* Export Controls */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 no-print">
        <div className="flex-1 max-w-md">
          <label htmlFor="report-scan-select" className="block text-xs font-medium text-slate-700 mb-1.5">
            Select Assessment Scan
          </label>
          <select
            id="report-scan-select"
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.projectName} {s.isDemo ? '[Demonstration Data] ' : ''}— {new Date(s.createdAt).toLocaleString()}
              </option>
            ))}
          </select>
        </div>

        {selectedScanId && (
          <div className="flex flex-wrap items-center gap-2">
            <a
              href={`/api/reports/${encodeURIComponent(selectedScanId)}/export?format=csv`}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export CSV</span>
            </a>
            <a
              href={`/api/reports/${encodeURIComponent(selectedScanId)}/export?format=json`}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export JSON</span>
            </a>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md whitespace-nowrap"
            >
              <Printer className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Print Assessment Report</span>
            </button>
          </div>
        )}
      </div>

      {/* Printable Assessment Body */}
      {loading && (
        <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
      )}

      {detail && !loading && (
        <article className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
          <div className="border-b border-slate-200 pb-5 flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs font-medium text-slate-500">
                CloudGuard IaC Security Assessment Report
              </div>
              <h2 className="text-xl font-bold text-slate-900">
                {detail.scan.projectName}
              </h2>
              {detail.scan.isDemo && (
                <div className="inline-block text-xs font-semibold text-amber-900 bg-amber-50 border border-amber-200 px-2 py-0.5 rounded">
                  Demonstration Data — Not a live Checkov scan
                </div>
              )}
            </div>

            <div className="text-xs text-slate-600 space-y-1 font-mono tabular-nums text-left sm:text-right">
              <div>Scan Date: {new Date(detail.scan.createdAt).toLocaleString()}</div>
              <div>Scanner Version: {detail.scan.scannerVersion}</div>
              <div>CIS Benchmark: {detail.scan.cisBenchmarkVersion}</div>
            </div>
          </div>

          {/* Summary KPIs */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200">
              <div className="text-xs text-slate-500">Files Scanned</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {detail.scan.fileCount}
              </div>
            </div>
            <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200">
              <div className="text-xs text-slate-500">Failed Findings</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-[#B91C1C] mt-1">
                {detail.scan.failedCount}
              </div>
            </div>
            <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200">
              <div className="text-xs text-slate-500">Passed Checks</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-[#15803D] mt-1">
                {detail.scan.passedCount}
              </div>
            </div>
            <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200">
              <div className="text-xs text-slate-500">Remediation Progress</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {remediationPct}%
              </div>
            </div>
          </div>

          {/* Remediation Progress Bar */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-600">
              <span>Remediation Completion ({resolvedCount} of {totalFindings} findings resolved)</span>
              <span className="font-mono tabular-nums">{remediationPct}%</span>
            </div>
            <div className="w-full h-2.5 bg-slate-100 rounded overflow-hidden">
              <div
                className="h-full bg-[#16A34A] transition-all duration-200"
                style={{ width: `${remediationPct}%` }}
              />
            </div>
          </div>

          {/* Findings Summary Table */}
          <div className="overflow-x-auto border border-slate-200 rounded-md">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Check ID</th>
                  <th className="py-2.5 px-3">Finding &amp; Resource</th>
                  <th className="py-2.5 px-3">CIS Mapping</th>
                  <th className="py-2.5 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {detail.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="py-2.5 px-3">
                      <SeverityIndicator severity={f.severity} />
                    </td>
                    <td className="py-2.5 px-3 font-mono font-medium text-slate-800 whitespace-nowrap">
                      {f.checkId}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-medium text-slate-900">{f.checkName}</div>
                      <div className="font-mono text-[11px] text-slate-500">
                        {f.resourceId} · {f.filePath}{f.startLine ? `:${f.startLine}` : ''}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">
                      {f.cisControlId
                        ? `${f.cisVersion} ${f.cisControlId} (${f.cisVerificationStatus})`
                        : 'No verified CIS mapping'}
                    </td>
                    <td className="py-2.5 px-3">
                      <WorkflowStatusIndicator status={f.workflowStatus} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>
      )}
    </div>
  );
}
