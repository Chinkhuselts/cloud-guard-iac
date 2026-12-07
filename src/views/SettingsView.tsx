import { CheckCircle2, RefreshCw, ServerCrash, Shield } from 'lucide-react';
import { TerraformCodeBlock } from '../components/TerraformCodeBlock.js';
import type { CisBenchmarkVersion, HealthResponse } from '../shared/types.js';

export function SettingsView({
  cisVersion,
  onCisVersionChange,
  health,
  onRefreshHealth,
}: {
  cisVersion: CisBenchmarkVersion;
  onCisVersionChange: (v: CisBenchmarkVersion) => void;
  health: HealthResponse | null;
  onRefreshHealth: () => void;
}) {
  return (
    <div className="space-y-6 max-w-4xl">
      {/* Scanner Connection Diagnostics */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Python Checkov Scanner Connection
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Configured server-side via <code className="font-mono">SCANNER_API_URL</code>
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshHealth}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Re-check Health</span>
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 space-y-1">
            <div className="text-slate-500">Scanner Service Status</div>
            <div className="flex items-center gap-1.5 font-semibold">
              {health?.scanner.status === 'online' ? (
                <>
                  <CheckCircle2 className="w-4 h-4 text-[#16A34A]" aria-hidden="true" />
                  <span className="text-[#15803D]">Online (Checkov {health.scanner.version})</span>
                </>
              ) : (
                <>
                  <ServerCrash className="w-4 h-4 text-[#DC2626]" aria-hidden="true" />
                  <span className="text-[#B91C1C]">Offline / Unreachable</span>
                </>
              )}
            </div>
          </div>

          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 space-y-1">
            <div className="text-slate-500">Configured Endpoint</div>
            <div className="font-mono text-slate-900">
              {health?.scanner.scannerUrlLabel ?? 'Loading...'}
            </div>
          </div>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-700">
            Running the Standalone Python FastAPI Checkov Service
          </div>
          <TerraformCodeBlock
            title="Docker Compose / Local Setup Commands"
            dark
            code={`# Option A: Docker Compose (Node.js connects via http://scanner:8000)\ndocker compose up --build\n\n# Option B: Local direct run (Node.js connects via http://127.0.0.1:8000)\ncd scanner-service && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000\n# In Node.js environment:\nSCANNER_API_URL=http://127.0.0.1:8000`}
          />
        </div>
      </section>

      {/* Benchmark & AI Analyst Posture */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <h2 className="text-base font-semibold text-slate-900">
          Compliance Benchmark &amp; Privacy Controls
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div>
            <label htmlFor="default-cis" className="block font-medium text-slate-700 mb-1.5">
              Active CIS AWS Foundations Version
            </label>
            <select
              id="default-cis"
              value={cisVersion}
              onChange={(e) => onCisVersionChange(e.target.value as CisBenchmarkVersion)}
              className="w-full px-3 py-2 bg-white border border-slate-300 rounded-md"
            >
              <option value="v1.5.0">CIS AWS Foundations Benchmark v1.5.0</option>
              <option value="v3.0.0">CIS AWS Foundations Benchmark v3.0.0</option>
            </select>
          </div>

          <div className="p-3.5 rounded-md bg-slate-50 border border-slate-200 space-y-1">
            <div className="text-slate-500">Gemini AI Security Analyst</div>
            <div className="font-medium text-slate-900">
              {health?.ai.configured
                ? `Configured (${health.ai.model}) · Server-side API key`
                : 'Not configured (set GEMINI_API_KEY in Settings > Secrets)'}
            </div>
          </div>
        </div>

        <div className="p-4 rounded-md bg-slate-50 border border-slate-200 text-xs text-slate-700 space-y-2">
          <div className="font-semibold text-slate-900 flex items-center gap-2">
            <Shield className="w-4 h-4 text-slate-700" aria-hidden="true" />
            <span>Active Application Security Guarantees</span>
          </div>
          <ul className="list-disc list-inside space-y-1 text-slate-600">
            <li>Source code files and ZIP contents are discarded immediately after deterministic scanning (SQLite stores metadata only).</li>
            <li>ZIP uploads undergo strict extension allowlisting, size caps, and path-traversal confinement before extraction.</li>
            <li>Secrets, tokens, passwords, and PEM keys are redacted server-side and require explicit user consent before Gemini AI analysis.</li>
            <li>No AWS credentials or cloud account access are required, and Terraform changes are never automatically applied.</li>
          </ul>
        </div>
      </section>
    </div>
  );
}
