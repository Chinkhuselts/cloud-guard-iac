import { CheckCircle2, ExternalLink, HelpCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import type { CisBenchmarkVersion, CisMappingEntry, FindingRecord } from '../shared/types.js';

export function CisComplianceView({
  cisVersion,
  onCisVersionChange,
  findings,
}: {
  cisVersion: CisBenchmarkVersion;
  onCisVersionChange: (v: CisBenchmarkVersion) => void;
  findings: FindingRecord[];
}) {
  const [entries, setEntries] = useState<CisMappingEntry[]>([]);
  const [versions, setVersions] = useState<
    Array<{ version: CisBenchmarkVersion; label: string; releaseNotes: string; benchmarkUrl: string }>
  >([]);
  const [filterMode, setFilterMode] = useState<'all' | 'verified' | 'needs_review'>('all');

  useEffect(() => {
    api.getCisCatalogue(cisVersion).then((data) => {
      setEntries(data.entries);
      setVersions(data.versions);
    });
  }, [cisVersion]);

  const activeMeta = versions.find((v) => v.version === cisVersion);
  const filteredEntries = entries.filter((e) =>
    filterMode === 'all' ? true : e.verificationStatus === filterMode
  );

  const unmappedFindings = findings.filter((f) => !f.cisControlId);

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              CIS AWS Foundations Benchmark Mapping Catalogue
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Version-controlled mapping between deterministic Checkov check IDs and verified CIS controls. Unverified checks never receive fabricated control IDs.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <label htmlFor="cis-catalogue-version" className="text-xs font-medium text-slate-700">
              Benchmark Version:
            </label>
            <select
              id="cis-catalogue-version"
              value={cisVersion}
              onChange={(e) => onCisVersionChange(e.target.value as CisBenchmarkVersion)}
              className="px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md"
            >
              <option value="v1.5.0">CIS AWS v1.5.0</option>
              <option value="v3.0.0">CIS AWS v3.0.0</option>
            </select>
          </div>
        </div>

        {activeMeta && (
          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-900">{activeMeta.label}</div>
              <p className="text-slate-600">{activeMeta.releaseNotes}</p>
            </div>
            <a
              href={activeMeta.benchmarkUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#2563EB] hover:underline font-medium whitespace-nowrap"
            >
              <span>Official CIS Benchmark</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>
        )}

        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
          <button
            type="button"
            onClick={() => setFilterMode('all')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
              filterMode === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            All Mappings ({entries.length})
          </button>
          <button
            type="button"
            onClick={() => setFilterMode('verified')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
              filterMode === 'verified' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Verified ({entries.filter((e) => e.verificationStatus === 'verified').length})
          </button>
          <button
            type="button"
            onClick={() => setFilterMode('needs_review')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
              filterMode === 'needs_review' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Needs Review ({entries.filter((e) => e.verificationStatus === 'needs_review').length})
          </button>
        </div>

        <div className="overflow-x-auto border border-slate-200 rounded-md">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Checkov ID</th>
                <th className="py-2.5 px-4">Control ID</th>
                <th className="py-2.5 px-4">Control Title</th>
                <th className="py-2.5 px-4">Verification</th>
                <th className="py-2.5 px-4 text-right">Active Findings</th>
                <th className="py-2.5 px-4 text-right">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {filteredEntries.map((entry) => {
                const matchingOpen = findings.filter(
                  (f) => f.checkId === entry.checkId && f.workflowStatus !== 'Resolved'
                ).length;

                return (
                  <tr key={`${entry.version}-${entry.checkId}`} className="hover:bg-slate-50">
                    <td className="py-3 px-4 font-mono font-medium text-slate-900 whitespace-nowrap">
                      {entry.checkId}
                    </td>
                    <td className="py-3 px-4 font-mono font-semibold text-slate-800 whitespace-nowrap">
                      {entry.controlId}
                    </td>
                    <td className="py-3 px-4 text-slate-700 max-w-md">
                      <div>{entry.controlTitle}</div>
                      {entry.notes && (
                        <div className="text-[11px] text-amber-800 mt-0.5">{entry.notes}</div>
                      )}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {entry.verificationStatus === 'verified' ? (
                        <span className="inline-flex items-center gap-1.5 text-[#15803D] font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Verified</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-[#B45309] font-medium">
                          <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Needs Review</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                      {matchingOpen}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <a
                        href={entry.sourceUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-[#2563EB] hover:underline whitespace-nowrap"
                      >
                        <span>Docs</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Unmapped Findings Transparency Section */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">
          Findings Without a Verified CIS Mapping ({unmappedFindings.length})
        </h3>
        <p className="text-xs text-slate-500">
          Checks such as KMS encryption for CloudWatch Log Groups or S3 SSE rules that do not have a verified 1:1 CIS AWS Foundations Benchmark control are explicitly shown as &ldquo;No verified CIS mapping&rdquo;.
        </p>
        {unmappedFindings.length > 0 && (
          <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
            {unmappedFindings.map((f) => (
              <div key={f.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <span className="font-mono font-medium text-slate-900">{f.checkId}</span>
                  <span className="text-slate-400 mx-2">·</span>
                  <span className="text-slate-700">{f.checkName}</span>
                </div>
                <span className="text-slate-500 font-medium">No verified CIS mapping</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
