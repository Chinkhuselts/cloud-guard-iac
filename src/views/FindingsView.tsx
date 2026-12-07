import { Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { SeverityIndicator, WorkflowStatusIndicator } from '../components/SeverityBadge.js';
import type { FindingRecord } from '../shared/types.js';

export function FindingsView({
  findings,
  onSelectFinding,
  onNavigateScan,
}: {
  findings: FindingRecord[];
  onSelectFinding: (findingId: string) => void;
  onNavigateScan: () => void;
}) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (statusFilter !== 'ALL' && f.workflowStatus !== statusFilter) return false;
      if (q) {
        const hay = `${f.checkId} ${f.checkName} ${f.resourceId} ${f.filePath} ${f.projectName ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, severityFilter, statusFilter]);

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by Check ID, resource, file path, or project..."
            className="w-full pl-9 pr-3 py-2 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-white border border-slate-300 rounded-md"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            aria-label="Filter by workflow status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-white border border-slate-300 rounded-md"
          >
            <option value="ALL">All Statuses</option>
            <option value="Open">Open</option>
            <option value="In Progress">In Progress</option>
            <option value="Accepted Risk">Accepted Risk</option>
            <option value="Resolved">Resolved</option>
          </select>

          <span className="text-xs font-mono tabular-nums text-slate-500 pl-2">
            {filtered.length} of {findings.length}
          </span>
        </div>
      </div>

      {/* Findings Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {findings.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm font-medium text-slate-900">No security findings recorded yet</p>
            <p className="text-xs text-slate-500">
              Run an AWS Terraform scan to populate deterministic findings here.
            </p>
            <button
              type="button"
              onClick={onNavigateScan}
              className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md"
            >
              Run New Scan
            </button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No findings match the current search or filter criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Severity</th>
                  <th className="py-2.5 px-4">Check ID</th>
                  <th className="py-2.5 px-4">Title</th>
                  <th className="py-2.5 px-4">Affected Resource</th>
                  <th className="py-2.5 px-4">File &amp; Line</th>
                  <th className="py-2.5 px-4">CIS Control</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {filtered.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => onSelectFinding(f.id)}
                    className="hover:bg-slate-50 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={f.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-slate-800 whitespace-nowrap">
                      {f.checkId}
                    </td>
                    <td className="py-3 px-4 text-slate-900 max-w-xs">
                      <div className="font-medium line-clamp-2">{f.checkName}</div>
                      {f.projectName && (
                        <div className="text-[11px] text-slate-500 mt-0.5">{f.projectName}</div>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">{f.resourceId}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {f.filePath}{f.startLine ? `:${f.startLine}` : ''}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {f.cisControlId ? (
                        <span
                          className={
                            f.cisVerificationStatus === 'verified'
                              ? 'text-slate-800 font-medium'
                              : 'text-amber-800'
                          }
                        >
                          {f.cisVersion} {f.cisControlId}
                          {f.cisVerificationStatus === 'needs_review' ? ' (Review)' : ''}
                        </span>
                      ) : (
                        <span className="text-slate-400">No verified CIS mapping</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <WorkflowStatusIndicator status={f.workflowStatus} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectFinding(f.id);
                        }}
                        className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8]"
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
