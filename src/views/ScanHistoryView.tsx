import { AlertTriangle, CheckCircle2, GitCompare, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { SeverityIndicator, WorkflowStatusIndicator } from '../components/SeverityBadge.js';
import { api } from '../lib/api.js';
import type {
  ScanComparisonResponse,
  ScanDetailResponse,
  ScanRecord,
} from '../shared/types.js';

export function ScanHistoryView({
  scans,
  selectedDetail,
  onSelectScan,
  onDeleteScan,
  onSelectFinding,
  onNavigateScan,
}: {
  scans: ScanRecord[];
  selectedDetail: ScanDetailResponse | null;
  onSelectScan: (scanId: string) => void;
  onDeleteScan: (scanId: string) => void;
  onSelectFinding: (findingId: string) => void;
  onNavigateScan: () => void;
}) {
  const [baseId, setBaseId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [comparison, setComparison] = useState<ScanComparisonResponse | null>(null);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

  const handleCompare = async () => {
    setCompareError(null);
    if (!baseId || !targetId) {
      setCompareError('Select both a baseline scan and a target scan to compare.');
      return;
    }
    if (baseId === targetId) {
      setCompareError('Select two different scans to compare.');
      return;
    }
    setComparing(true);
    try {
      const res = await api.compareScans(baseId, targetId);
      setComparison(res);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Failed to compare scans.');
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scan History Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Scan History</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Metadata-only history of AWS Terraform configuration reviews
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigateScan}
            className="px-3.5 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md whitespace-nowrap"
          >
            New Scan
          </button>
        </div>

        {scans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No scans recorded yet. Start a new scan to inspect findings and history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Scan Date</th>
                  <th className="py-2.5 px-4">Project</th>
                  <th className="py-2.5 px-4">Scanner</th>
                  <th className="py-2.5 px-4">CIS</th>
                  <th className="py-2.5 px-4 text-right">Files</th>
                  <th className="py-2.5 px-4 text-right">Failed</th>
                  <th className="py-2.5 px-4 text-right">Passed</th>
                  <th className="py-2.5 px-4 text-right">Errors</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {scans.map((s) => {
                  const isSelected = selectedDetail?.scan.id === s.id;
                  return (
                    <tr
                      key={s.id}
                      className={`transition-colors ${
                        isSelected ? 'bg-blue-50/50' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                        {new Date(s.createdAt).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-medium text-slate-900">
                        <div className="flex items-center gap-2">
                          <span>{s.projectName}</span>
                          {s.isDemo && (
                            <span className="text-[11px] font-medium text-amber-800 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded whitespace-nowrap">
                              Demonstration Data
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {s.scannerVersion}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {s.cisBenchmarkVersion}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums">{s.fileCount}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-[#B91C1C]">
                        {s.failedCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-[#15803D]">
                        {s.passedCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-amber-700">
                        {s.parsingErrorCount + s.unsupportedCount}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onSelectScan(s.id)}
                            className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8]"
                          >
                            {isSelected ? 'Viewing' : 'Inspect'}
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteScan(s.id)}
                            className="text-slate-400 hover:text-red-600 p-1 rounded"
                            aria-label={`Delete scan ${s.projectName}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Two-Scan Comparison Tool */}
      {scans.length >= 2 && (
        <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-slate-700" aria-hidden="true" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Compare Two Scans</h3>
              <p className="text-xs text-slate-500">
                Track newly introduced, resolved, and persistent findings across iterations
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
            <div>
              <label htmlFor="base-scan" className="block text-xs font-medium text-slate-700 mb-1.5">
                Baseline Scan
              </label>
              <select
                id="base-scan"
                value={baseId}
                onChange={(e) => setBaseId(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md"
              >
                <option value="">Select baseline scan...</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.projectName} ({new Date(s.createdAt).toLocaleDateString()} · {s.failedCount} findings)
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="target-scan" className="block text-xs font-medium text-slate-700 mb-1.5">
                Target Scan
              </label>
              <select
                id="target-scan"
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md"
              >
                <option value="">Select target scan...</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.projectName} ({new Date(s.createdAt).toLocaleDateString()} · {s.failedCount} findings)
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={handleCompare}
              disabled={comparing}
              className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-slate-300 rounded-md whitespace-nowrap"
            >
              {comparing ? 'Comparing...' : 'Compare Scans'}
            </button>
          </div>

          {compareError && <p className="text-xs text-red-600">{compareError}</p>}

          {comparison && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-3 border-t border-slate-100">
              <div className="p-4 rounded-md bg-red-50/60 border border-red-200 space-y-2">
                <div className="text-xs font-semibold text-[#B91C1C]">
                  Newly Introduced ({comparison.addedFindings.length})
                </div>
                {comparison.addedFindings.length === 0 ? (
                  <p className="text-xs text-slate-600">No new findings introduced.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {comparison.addedFindings.map((f) => (
                      <li key={f.id} className="font-mono text-slate-800">
                        {f.checkId} · {f.resourceId}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-md bg-emerald-50/60 border border-emerald-200 space-y-2">
                <div className="text-xs font-semibold text-[#15803D]">
                  Resolved ({comparison.resolvedFindings.length})
                </div>
                {comparison.resolvedFindings.length === 0 ? (
                  <p className="text-xs text-slate-600">No baseline findings resolved yet.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {comparison.resolvedFindings.map((f) => (
                      <li key={f.id} className="font-mono text-slate-800">
                        {f.checkId} · {f.resourceId}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-2">
                <div className="text-xs font-semibold text-slate-800">
                  Persistent ({comparison.persistentFindings.length})
                </div>
                {comparison.persistentFindings.length === 0 ? (
                  <p className="text-xs text-slate-600">No persistent findings across both scans.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {comparison.persistentFindings.map((f) => (
                      <li key={f.id} className="font-mono text-slate-800">
                        {f.checkId} · {f.resourceId}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>
      )}

      {/* Selected Scan Detail Panel */}
      {selectedDetail && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  {selectedDetail.scan.projectName}
                </h3>
                {selectedDetail.scan.isDemo && (
                  <span className="text-[11px] font-medium text-amber-800 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded">
                    Demonstration Data
                  </span>
                )}
              </div>
              <div className="text-xs text-slate-500 font-mono mt-0.5">
                {new Date(selectedDetail.scan.createdAt).toLocaleString()} · Scanner {selectedDetail.scan.scannerVersion} · CIS {selectedDetail.scan.cisBenchmarkVersion}
              </div>
            </div>
          </div>

          {selectedDetail.issues.length > 0 && (
            <div className="px-5 py-3 bg-amber-50 border-b border-amber-200 text-xs text-amber-900 space-y-1">
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 text-amber-700" aria-hidden="true" />
                <span>Parsing Errors &amp; Unsupported Resources ({selectedDetail.issues.length})</span>
              </div>
              {selectedDetail.issues.map((issue) => (
                <div key={issue.id} className="font-mono">
                  {issue.issueType}: {issue.filePath} — {issue.message}
                </div>
              ))}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Severity</th>
                  <th className="py-2.5 px-4">Check ID</th>
                  <th className="py-2.5 px-4">Finding</th>
                  <th className="py-2.5 px-4">Resource</th>
                  <th className="py-2.5 px-4">CIS Control</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {selectedDetail.findings.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-50">
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={f.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-slate-800 whitespace-nowrap">
                      {f.checkId}
                    </td>
                    <td className="py-3 px-4 text-slate-800 max-w-xs">{f.checkName}</td>
                    <td className="py-3 px-4 font-mono text-slate-600">{f.resourceId}</td>
                    <td className="py-3 px-4 text-slate-600 whitespace-nowrap">
                      {f.cisControlId ? `${f.cisVersion} ${f.cisControlId}` : 'No verified CIS mapping'}
                    </td>
                    <td className="py-3 px-4">
                      <WorkflowStatusIndicator status={f.workflowStatus} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectFinding(f.id)}
                        className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8]"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selectedDetail.passedChecks.length > 0 && (
            <div className="px-5 py-3 bg-slate-50 border-t border-slate-200 text-xs text-slate-600 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#16A34A]" aria-hidden="true" />
              <span>
                <strong className="font-mono tabular-nums">{selectedDetail.passedChecks.length}</strong> deterministic Checkov checks passed on supported AWS resources.
              </span>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
