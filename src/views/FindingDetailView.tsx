import { ArrowLeft, Check, ExternalLink, Info, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { AiAnalystPanel } from '../components/AiAnalystPanel.js';
import { SeverityIndicator, WorkflowStatusIndicator } from '../components/SeverityBadge.js';
import { TerraformCodeBlock } from '../components/TerraformCodeBlock.js';
import { api } from '../lib/api.js';
import type { FindingRecord, WorkflowStatus } from '../shared/types.js';

const WORKFLOW_STATUSES: WorkflowStatus[] = ['Open', 'In Progress', 'Accepted Risk', 'Resolved'];

function isSafeHttpUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function FindingDetailView({
  finding,
  aiConfigured,
  onBack,
  onFindingUpdated,
}: {
  finding: FindingRecord;
  aiConfigured: boolean;
  onBack: () => void;
  onFindingUpdated: (updated: FindingRecord) => void;
}) {
  const [workflowStatus, setWorkflowStatus] = useState<WorkflowStatus>(finding.workflowStatus);
  const [remediationNotes, setRemediationNotes] = useState(finding.remediationNotes);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);
    setSavedNotice(false);
    try {
      const res = await api.updateFinding(finding.id, {
        workflowStatus,
        remediationNotes,
      });
      onFindingUpdated(res.finding);
      setSavedNotice(true);
      setTimeout(() => setSavedNotice(false), 2000);
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Failed to update finding.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to Findings</span>
        </button>

        <div className="flex items-center gap-2 text-xs text-slate-500">
          <span>Deterministic severity source:</span>
          <span className="font-mono text-slate-700">{finding.severitySource}</span>
        </div>
      </div>

      {/* Header Summary Panel */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityIndicator severity={finding.severity} />
              <WorkflowStatusIndicator status={finding.workflowStatus} />
              <span className="font-mono text-xs font-semibold text-slate-700">{finding.checkId}</span>
            </div>
            <h2 className="text-lg font-semibold text-slate-900">{finding.checkName}</h2>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              {finding.projectName && (
                <>
                  <span>{finding.projectName}</span>
                  <span aria-hidden="true">·</span>
                </>
              )}
              <span className="font-mono text-slate-700">{finding.resourceId}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {finding.filePath}
                {finding.startLine ? `:${finding.startLine}${finding.endLine ? `-${finding.endLine}` : ''}` : ''}
              </span>
            </div>
          </div>
        </div>

        {/* Metadata strip */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-3 border-t border-slate-100 text-xs">
          <div>
            <div className="text-slate-500">Affected Resource Type</div>
            <div className="font-mono font-medium text-slate-900 mt-0.5">{finding.resourceType}</div>
          </div>
          <div>
            <div className="text-slate-500">CIS AWS Foundations ({finding.cisVersion})</div>
            {finding.cisControlId ? (
              <div className="mt-0.5 space-y-0.5">
                <div className="font-medium text-slate-900">
                  Control {finding.cisControlId} — {finding.cisControlTitle}
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={
                      finding.cisVerificationStatus === 'verified'
                        ? 'text-[#15803D] font-medium'
                        : 'text-[#B45309] font-medium'
                    }
                  >
                    {finding.cisVerificationStatus === 'verified'
                      ? 'Verified CIS mapping'
                      : 'Needs review'}
                  </span>
                  {isSafeHttpUrl(finding.cisSourceUrl) && (
                    <a
                      href={finding.cisSourceUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[#2563EB] hover:underline"
                    >
                      <span>Reference</span>
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  )}
                </div>
              </div>
            ) : (
              <div className="font-medium text-slate-600 mt-0.5">No verified CIS mapping</div>
            )}
          </div>
          <div>
            <div className="text-slate-500">Checkov Guidance</div>
            {isSafeHttpUrl(finding.remediationGuidance) ? (
              <a
                href={finding.remediationGuidance}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-[#2563EB] hover:underline font-medium mt-0.5 break-all"
              >
                <span>Open Checkov policy documentation</span>
                <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
              </a>
            ) : (
              <div className="text-slate-600 mt-0.5">No external policy URL provided</div>
            )}
          </div>
        </div>
      </section>

      {/* Source Evidence & Remediation Tracking */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-4">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">Original Configuration Evidence</h3>
              <span className="text-xs font-mono text-slate-500">
                {finding.filePath}
                {finding.startLine ? ` (Lines ${finding.startLine}–${finding.endLine ?? finding.startLine})` : ''}
              </span>
            </div>

            {finding.evidenceSnippet ? (
              <TerraformCodeBlock
                code={finding.evidenceSnippet}
                title={`${finding.filePath} — Session Evidence`}
              />
            ) : (
              <div className="p-4 rounded-md bg-slate-50 border border-slate-200 text-xs text-slate-600 flex items-start gap-2.5">
                <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  Source code is not stored in SQLite by default after the server restarts. Re-run the scan in <strong>New Scan</strong> to inspect live inline HCL snippets for this finding.
                </div>
              </div>
            )}
          </section>

          <AiAnalystPanel finding={finding} aiConfigured={aiConfigured} />
        </div>

        {/* Remediation Workflow Sidebar */}
        <aside className="space-y-4">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-slate-700" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900">Remediation Tracking</h3>
            </div>

            <div>
              <label htmlFor="workflow-status" className="block text-xs font-medium text-slate-700 mb-1.5">
                Workflow Status
              </label>
              <select
                id="workflow-status"
                value={workflowStatus}
                onChange={(e) => setWorkflowStatus(e.target.value as WorkflowStatus)}
                className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
              >
                {WORKFLOW_STATUSES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="remediation-notes" className="block text-xs font-medium text-slate-700 mb-1.5">
                Remediation Notes
              </label>
              <textarea
                id="remediation-notes"
                rows={5}
                value={remediationNotes}
                onChange={(e) => setRemediationNotes(e.target.value)}
                placeholder="Document planned Terraform PR, compensating controls, or risk acceptance rationale..."
                className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
              />
            </div>

            {saveError && <p className="text-xs text-red-600">{saveError}</p>}

            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-slate-300 rounded-md transition-colors"
            >
              {savedNotice ? (
                <>
                  <Check className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Saved</span>
                </>
              ) : (
                <span>{saving ? 'Saving...' : 'Save Remediation Update'}</span>
              )}
            </button>

            <div className="pt-3 border-t border-slate-100 text-[11px] text-slate-500 space-y-1">
              <div>Last updated: <span className="font-mono">{new Date(finding.updatedAt).toLocaleString()}</span></div>
              <div>CloudGuard never auto-applies Terraform edits or deploys cloud resources.</div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
