import { AlertCircle, CheckCircle2, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import { useState } from 'react';
import { api } from '../lib/api.js';
import type { AiAnalysisResult, FindingRecord, RedactionPreview } from '../shared/types.js';
import { TerraformCodeBlock } from './TerraformCodeBlock.js';

export function AiAnalystPanel({
  finding,
  aiConfigured,
}: {
  finding: FindingRecord;
  aiConfigured: boolean;
}) {
  const [preview, setPreview] = useState<RedactionPreview | null>(null);
  const [consentChecked, setConsentChecked] = useState(false);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysis, setAnalysis] = useState<AiAnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handlePreparePreview = async () => {
    setError(null);
    setLoadingPreview(true);
    try {
      const res = await api.previewRedaction(finding.evidenceSnippet ?? '');
      setPreview(res);
      setConsentChecked(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to prepare redaction preview.');
    } finally {
      setLoadingPreview(false);
    }
  };

  const handleAnalyze = async () => {
    if (!consentChecked) return;
    setError(null);
    setAnalyzing(true);
    try {
      const res = await api.analyzeFinding({
        findingId: finding.id,
        consentConfirmed: true,
        snippet: finding.evidenceSnippet ?? '',
      });
      setAnalysis(res.analysis);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gemini AI analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-4">
        <div>
          <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[#2563EB]" aria-hidden="true" />
            <span>Gemini AI Security Analyst</span>
          </h3>
          <p className="text-xs text-slate-500 mt-1">
            Explains deterministic findings and proposes safer Terraform HCL. Never alters scanner severity or invents CIS compliance.
          </p>
        </div>

        <div className="text-xs text-slate-500 font-mono">
          {aiConfigured ? 'Model: gemini-4-hydrogen' : 'GEMINI_API_KEY not configured'}
        </div>
      </div>

      {!aiConfigured && (
        <div className="p-3.5 rounded-md bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-start gap-2.5">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" aria-hidden="true" />
          <div>
            <div className="font-semibold">AI Analyst unavailable</div>
            <p className="mt-0.5 text-amber-800">
              Configure <code className="font-mono">GEMINI_API_KEY</code> in AI Studio Settings &gt; Secrets to enable on-demand remediation explanations. Deterministic Checkov scanning continues to operate independently.
            </p>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-md bg-red-50 border border-red-200 text-xs text-red-900 flex items-start gap-2.5">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-600" aria-hidden="true" />
          <div>{error}</div>
        </div>
      )}

      {!preview && !analysis && (
        <div className="space-y-3">
          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 text-xs text-slate-600 flex items-start gap-2.5">
            <Lock className="w-4 h-4 shrink-0 mt-0.5 text-slate-500" aria-hidden="true" />
            <div>
              Before sending any configuration evidence to Gemini, CloudGuard runs server-side secret redaction and asks for your explicit consent.
            </div>
          </div>
          <button
            type="button"
            onClick={handlePreparePreview}
            disabled={loadingPreview || !aiConfigured}
            className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-slate-300 disabled:cursor-not-allowed rounded-md transition-colors whitespace-nowrap"
          >
            {loadingPreview ? 'Preparing redacted preview...' : 'Review Redacted Evidence & Request AI Analysis'}
          </button>
        </div>
      )}

      {preview && !analysis && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-800">
                Redaction Preview (what will be sent to Gemini)
              </span>
              <span className="font-mono tabular-nums text-slate-600">
                {preview.redactionCount} secret{preview.redactionCount === 1 ? '' : 's'} redacted
                {preview.redactedTypes.length > 0 ? ` · ${preview.redactedTypes.join(', ')}` : ''}
              </span>
            </div>
            <TerraformCodeBlock
              code={
                preview.redactedSnippet ||
                `# No inline snippet available in current session.\n# Only deterministic finding metadata (${finding.checkId} on ${finding.resourceId}) will be shared.`
              }
              title="Redacted Evidence Payload"
            />
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={consentChecked}
              onChange={(e) => setConsentChecked(e.target.checked)}
              className="mt-0.5 rounded border-slate-300 text-[#2563EB] focus:ring-[#2563EB]"
            />
            <span>
              I have reviewed the redacted payload above and consent to sending it with finding metadata ({finding.checkId}) to Gemini AI for remediation guidance.
            </span>
          </label>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={!consentChecked || analyzing || !aiConfigured}
              className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-slate-300 disabled:cursor-not-allowed rounded-md transition-colors whitespace-nowrap"
            >
              {analyzing ? 'Generating structured analysis...' : 'Confirm Consent & Analyze Finding'}
            </button>
            <button
              type="button"
              onClick={() => setPreview(null)}
              disabled={analyzing}
              className="px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {analysis && (
        <div className="space-y-5 pt-1">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span className="inline-flex items-center gap-1.5 text-[#15803D] font-medium">
              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Validated JSON response from {analysis.model}</span>
            </span>
            <span className="font-mono tabular-nums">
              {new Date(analysis.analyzedAt).toLocaleString()}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-900">Technical Explanation</h4>
              <p className="text-xs leading-relaxed text-slate-700">{analysis.summary}</p>
            </div>
            <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-900">Potential Security Impact</h4>
              <p className="text-xs leading-relaxed text-slate-700">{analysis.securityImpact}</p>
            </div>
          </div>

          <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
            <h4 className="text-xs font-semibold text-slate-900">Realistic Attack Scenario</h4>
            <p className="text-xs leading-relaxed text-slate-700">{analysis.attackScenario}</p>
          </div>

          <div className="space-y-2">
            <h4 className="text-xs font-semibold text-slate-900">Recommended Remediation Steps</h4>
            <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-4">
              {analysis.remediationSteps.map((step, i) => (
                <li key={i} className="leading-relaxed">
                  {step}
                </li>
              ))}
            </ol>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-semibold text-slate-900">
                Example Safer Terraform Configuration (Manual Review Required)
              </h4>
              <span className="text-[11px] text-slate-500 inline-flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                <span>Never auto-applied</span>
              </span>
            </div>
            <TerraformCodeBlock code={analysis.saferTerraformCode} title="remediated_example.tf" />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-900">Why This Configuration Is Safer</h4>
              <p className="text-xs leading-relaxed text-slate-700">{analysis.whySafer}</p>
            </div>
            <div className="p-4 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-900">Trade-offs & Operational Considerations</h4>
              <ul className="list-disc list-inside space-y-1 text-xs text-slate-700">
                {analysis.tradeoffsAndConsiderations.map((item, i) => (
                  <li key={i} className="leading-relaxed">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => {
                setAnalysis(null);
                setPreview(null);
              }}
              className="px-3 py-1.5 text-xs font-medium text-slate-600 border border-slate-200 rounded hover:bg-slate-50"
            >
              Reset AI Analysis
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
