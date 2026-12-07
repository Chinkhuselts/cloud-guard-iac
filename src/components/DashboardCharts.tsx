import type { ScanTrendPoint, SeveritySummary, WorkflowStatus } from '../shared/types.js';

export function SeverityDistributionChart({ summary }: { summary: SeveritySummary }) {
  const total = summary.critical + summary.high + summary.medium + summary.low;

  const rows: Array<{
    label: string;
    count: number;
    color: string;
    trackBg: string;
  }> = [
    { label: 'Critical', count: summary.critical, color: '#DC2626', trackBg: '#FEE2E2' },
    { label: 'High', count: summary.high, color: '#EA580C', trackBg: '#FFEDD5' },
    { label: 'Medium', count: summary.medium, color: '#D97706', trackBg: '#FEF3C7' },
    { label: 'Low', count: summary.low, color: '#0284C7', trackBg: '#E0F2FE' },
  ];

  return (
    <div className="bg-white border border-slate-200 rounded-lg p-5">
      <div className="flex items-baseline justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Vulnerability Severity Distribution</h3>
          <p className="text-xs text-slate-500 mt-0.5">Deterministic scanner & policy severity totals</p>
        </div>
        <span className="text-xs font-mono tabular-nums text-slate-600">{total} total</span>
      </div>

      {/* Proportional stacked SVG bar */}
      <div className="mb-5">
        <svg viewBox="0 0 400 16" className="w-full h-3 rounded overflow-hidden bg-slate-100" role="img" aria-label="Vulnerability severity distribution chart">
          {total > 0 && (() => {
            let offset = 0;
            return rows.map((row) => {
              const width = (row.count / total) * 400;
              if (width <= 0) return null;
              const x = offset;
              offset += width;
              return <rect key={row.label} x={x} y={0} width={width} height={16} fill={row.color} />;
            });
          })()}
        </svg>
      </div>

      <div className="space-y-3">
        {rows.map((row) => {
          const pct = total > 0 ? Math.round((row.count / total) * 100) : 0;
          return (
            <div key={row.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700">{row.label}</span>
                <span className="font-mono tabular-nums text-slate-600">
                  {row.count} <span className="text-slate-400">({pct}%)</span>
                </span>
              </div>
              <div className="w-full h-2 rounded overflow-hidden" style={{ backgroundColor: row.trackBg }}>
                <div
                  className="h-full rounded transition-all duration-200"
                  style={{ width: `${pct}%`, backgroundColor: row.color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function RemediationStatusChart({
  statusCounts,
}: {
  statusCounts: Record<WorkflowStatus, number>;
}) {
  const total =
    (statusCounts.Open ?? 0) +
    (statusCounts['In Progress'] ?? 0) +
    (statusCounts['Accepted Risk'] ?? 0) +
    (statusCounts.Resolved ?? 0);

  const items: Array<{ label: WorkflowStatus; count: number; color: string; bg: string }> = [
    { label: 'Open', count: statusCounts.Open ?? 0, color: '#DC2626', bg: '#FEE2E2' },
    { label: 'In Progress', count: statusCounts['In Progress'] ?? 0, color: '#2563EB', bg: '#DBEAFE' },
    { label: 'Accepted Risk', count: statusCounts['Accepted Risk'] ?? 0, color: '#D97706', bg: '#FEF3C7' },
    { label: 'Resolved', count: statusCounts.Resolved ?? 0, color: '#16A34A', bg: '#DCFCE7' },
  ];

  // SVG Donut math
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  let cumulative = 0;

  return (
    <div className="bg-white border border-slate-200 rounded-lg p-5">
      <div className="flex items-baseline justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Remediation Status</h3>
          <p className="text-xs text-slate-500 mt-0.5">Engineering triage & resolution progress</p>
        </div>
        <span className="text-xs font-mono tabular-nums text-slate-600">
          {total > 0 ? Math.round(((statusCounts.Resolved ?? 0) / total) * 100) : 0}% resolved
        </span>
      </div>

      <div className="flex flex-col sm:flex-row items-center gap-6">
        <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
          <svg viewBox="0 0 120 120" className="w-32 h-32 -rotate-90" role="img" aria-label="Remediation status chart">
            <circle cx="60" cy="60" r={radius} fill="none" stroke="#F1F5F9" strokeWidth="14" />
            {total > 0 &&
              items.map((item) => {
                if (item.count === 0) return null;
                const dash = (item.count / total) * circumference;
                const offset = -cumulative;
                cumulative += dash;
                return (
                  <circle
                    key={item.label}
                    cx="60"
                    cy="60"
                    r={radius}
                    fill="none"
                    stroke={item.color}
                    strokeWidth="14"
                    strokeDasharray={`${dash} ${circumference}`}
                    strokeDashoffset={offset}
                  />
                );
              })}
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="text-xl font-semibold font-mono tabular-nums text-slate-900">{total}</span>
            <span className="text-[11px] text-slate-500">findings</span>
          </div>
        </div>

        <div className="flex-1 w-full space-y-2.5">
          {items.map((item) => {
            const pct = total > 0 ? Math.round((item.count / total) * 100) : 0;
            return (
              <div key={item.label} className="flex items-center justify-between text-xs py-1 border-b border-slate-100 last:border-0">
                <div className="flex items-center gap-2">
                  <span
                    className="w-2.5 h-2.5 rounded-sm shrink-0"
                    style={{ backgroundColor: item.color }}
                    aria-hidden="true"
                  />
                  <span className="font-medium text-slate-700">{item.label}</span>
                </div>
                <span className="font-mono tabular-nums text-slate-700">
                  {item.count} <span className="text-slate-400">({pct}%)</span>
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

export function ScanTrendsChart({ trends }: { trends: ScanTrendPoint[] }) {
  const maxFindings = Math.max(1, ...trends.map((t) => t.findings));
  const maxScans = Math.max(1, ...trends.map((t) => t.scans));

  return (
    <div className="bg-white border border-slate-200 rounded-lg p-5">
      <div className="flex items-baseline justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Your Scan Trends Over Time</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Daily scan volume and security findings for this session
          </p>
        </div>
        <span className="text-xs font-mono tabular-nums text-slate-500">
          {trends.length} active day{trends.length === 1 ? '' : 's'}
        </span>
      </div>

      {trends.length === 0 ? (
        <p className="text-xs text-slate-500 py-4">No scan activity recorded for this session yet.</p>
      ) : (
        <div className="space-y-2.5">
          {trends.map((point) => {
            const scanPct = Math.max(6, Math.round((point.scans / maxScans) * 100));
            const findingPct =
              point.findings > 0 ? Math.max(6, Math.round((point.findings / maxFindings) * 100)) : 0;
            return (
              <div key={point.date} className="grid grid-cols-[88px_1fr_auto] items-center gap-3 text-xs">
                <span className="font-mono tabular-nums text-slate-600">{point.date}</span>
                <div className="space-y-1">
                  <div className="h-1.5 bg-slate-100 rounded overflow-hidden">
                    <div
                      className="h-full bg-[#2563EB] rounded"
                      style={{ width: `${scanPct}%` }}
                      title={`${point.scans} scan(s)`}
                    />
                  </div>
                  <div className="h-1.5 bg-slate-100 rounded overflow-hidden">
                    <div
                      className="h-full bg-[#DC2626] rounded"
                      style={{ width: `${findingPct}%` }}
                      title={`${point.findings} finding(s)`}
                    />
                  </div>
                </div>
                <div className="text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                  <span className="text-[#2563EB]">{point.scans}s</span>
                  <span className="text-slate-400"> · </span>
                  <span className="text-[#B91C1C]">{point.findings}f</span>
                </div>
              </div>
            );
          })}
          <div className="pt-2 border-t border-slate-100 flex items-center gap-4 text-[11px] text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[#2563EB]" aria-hidden="true" />
              Scans run
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-sm bg-[#DC2626]" aria-hidden="true" />
              Findings detected
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
