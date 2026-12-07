import { AlertTriangle, ArrowRight, Database, Lock, ScanSearch, ServerCrash } from 'lucide-react';
import {
  RemediationStatusChart,
  ScanTrendsChart,
  SeverityDistributionChart,
} from '../components/DashboardCharts.js';
import type { DashboardMetrics, HealthResponse } from '../shared/types.js';

export function DashboardView({
  metrics,
  loading,
  health,
  onNavigateScan,
  onSelectScan,
  onLoadDemo,
  loadingDemo,
}: {
  metrics: DashboardMetrics | null;
  loading: boolean;
  health: HealthResponse | null;
  onNavigateScan: () => void;
  onSelectScan: (scanId: string) => void;
  onLoadDemo: () => void;
  loadingDemo: boolean;
}) {
  if (loading && !metrics) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((n) => (
            <div key={n} className="h-24 bg-white border border-slate-200 rounded-lg animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
          <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Scanner availability status banner */}
      {health && health.scanner.status === 'offline' && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <ServerCrash className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-xs text-amber-950 space-y-1">
              <div className="font-semibold text-sm">
                {health.scanner.healthState === 'auth_failed'
                  ? 'Python Checkov scanner authentication failed'
                  : health.scanner.healthState === 'not_configured'
                  ? 'Python Checkov scanner URL is not configured'
                  : 'Python Checkov scanner service is unreachable'}
              </div>
              <p className="text-amber-900">
                {health.scanner.error ?? 'Unable to reach SCANNER_API_URL.'} Live scans require the standalone FastAPI Checkov service to be reachable and authorized. CloudGuard never fabricates scan results while offline.
              </p>
            </div>
          </div>
          <div className="text-xs font-mono text-amber-900 bg-amber-100/80 px-3 py-1.5 rounded border border-amber-200 shrink-0">
            SCANNER_API_URL: {health.scanner.scannerUrlLabel}
          </div>
        </div>
      )}

      {/* Explicit demonstration data notice if demo scans exist */}
      {metrics && metrics.demoScanCount > 0 && (
        <div className="bg-slate-100 border border-slate-300 rounded-lg px-4 py-3 flex items-center justify-between gap-3 text-xs text-slate-700">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-slate-600 shrink-0" aria-hidden="true" />
            <span>
              Metrics currently include <strong className="font-semibold">{metrics.demoScanCount}</strong> explicitly labeled <strong>Demonstration Data</strong> scan{metrics.demoScanCount === 1 ? '' : 's'} alongside <strong className="font-semibold">{metrics.realScanCount}</strong> live Checkov scan{metrics.realScanCount === 1 ? '' : 's'}.
            </span>
          </div>
        </div>
      )}

      {/* Empty State */}
      {metrics && metrics.totalScans === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-10 text-center max-w-2xl mx-auto space-y-4">
          <div className="w-12 h-12 rounded-lg bg-slate-100 border border-slate-200 flex items-center justify-center mx-auto">
            <ScanSearch className="w-6 h-6 text-slate-700" aria-hidden="true" />
          </div>
          <div className="space-y-1.5">
            <h2 className="text-lg font-semibold text-slate-900">No Terraform scans recorded yet</h2>
            <p className="text-sm text-slate-600 max-w-lg mx-auto">
              Submit AWS Terraform HCL code or upload <code className="font-mono text-xs">.tf</code>, <code className="font-mono text-xs">.tf.json</code>, or <code className="font-mono text-xs">.zip</code> archives to run deterministic Checkov analysis.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              type="button"
              onClick={onNavigateScan}
              className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md transition-colors whitespace-nowrap"
            >
              Start First Scan
            </button>
            <button
              type="button"
              onClick={onLoadDemo}
              disabled={loadingDemo}
              className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap"
            >
              {loadingDemo ? 'Loading demonstration scan...' : 'Load Demonstration Data Preview'}
            </button>
          </div>
        </div>
      ) : metrics ? (
        <>
          {/* Primary KPI Grid (current session only) */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Your Total Scans</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {metrics.totalScans}
              </div>
              <div className="text-xs text-slate-500 mt-1 font-mono tabular-nums">
                {metrics.successfulScans} ok · {metrics.failedScans} failed · {metrics.totalFilesScanned} files
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Total Security Findings</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {metrics.totalFindings}
              </div>
              <div className="text-xs text-slate-500 mt-1 font-mono tabular-nums">
                {metrics.severityDistribution.critical} Crit · {metrics.severityDistribution.high} High · {metrics.severityDistribution.medium} Med · {metrics.severityDistribution.low} Low
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">Checks Outcome</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {metrics.passedChecks} <span className="text-sm font-normal text-slate-400">/</span> {metrics.failedChecks}
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Passed checks · Failed checks
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs text-slate-500">CIS Control Coverage</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                {metrics.cisMappedFindings}
              </div>
              <div className="text-xs text-slate-500 mt-1 font-mono tabular-nums">
                {metrics.cisVerifiedFindings} verified mappings
              </div>
            </div>
          </div>

          {/* Separate Parsing / Unsupported Warning Strip */}
          {(metrics.parsingErrors > 0 || metrics.unsupportedResources > 0) && (
            <div className="bg-amber-50 border border-amber-200 rounded-lg px-4 py-3 flex items-center gap-2.5 text-xs text-amber-900">
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-700" aria-hidden="true" />
              <span>
                <strong className="font-semibold font-mono tabular-nums">{metrics.parsingErrors}</strong> parsing error{metrics.parsingErrors === 1 ? '' : 's'} and <strong className="font-semibold font-mono tabular-nums">{metrics.unsupportedResources}</strong> unsupported resource{metrics.unsupportedResources === 1 ? '' : 's'} detected. Missing scanner evidence is never counted as a pass.
              </span>
            </div>
          )}

          {/* Charts & Scan Trends */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <SeverityDistributionChart summary={metrics.severityDistribution} />
            <RemediationStatusChart statusCounts={metrics.remediationStatus} />
          </div>
          <ScanTrendsChart trends={metrics.scanTrends} />

          {/* Recent Scans Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Recent Scans</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Latest AWS Terraform assessments (metadata only)
                </p>
              </div>
              <button
                type="button"
                onClick={onNavigateScan}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8] whitespace-nowrap"
              >
                <span>Run New Scan</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-2.5 px-4">Scan Date</th>
                    <th className="py-2.5 px-4">Project Name</th>
                    <th className="py-2.5 px-4 text-right">Files</th>
                    <th className="py-2.5 px-4 text-right">Findings</th>
                    <th className="py-2.5 px-4 text-right">Passed</th>
                    <th className="py-2.5 px-4">CIS Version</th>
                    <th className="py-2.5 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {metrics.recentScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-50/80 transition-colors">
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                        {new Date(scan.createdAt).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-medium text-slate-900">
                        <div className="flex items-center gap-2">
                          <span>{scan.projectName}</span>
                          {scan.isDemo && (
                            <span className="text-[11px] font-medium text-amber-800 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded whitespace-nowrap">
                              Demonstration Data
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                        {scan.fileCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                        {scan.failedCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-[#15803D]">
                        {scan.passedCount}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {scan.cisBenchmarkVersion}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => onSelectScan(scan.id)}
                          className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8] whitespace-nowrap"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
          <div className="bg-slate-50 border border-slate-200 rounded-lg px-4 py-3 flex items-center gap-2.5 text-xs text-slate-600">
            <Lock className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
            <span>
              Your scans, findings, and statistics are isolated to this browser&apos;s server-managed guest session (<code className="font-mono">HttpOnly</code> cookie, valid 7 days). Guest data does not follow across different browsers or devices.
            </span>
          </div>
        </>
      ) : null}
    </div>
  );
}
