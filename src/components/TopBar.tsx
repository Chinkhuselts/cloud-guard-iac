import { Menu, Plus } from 'lucide-react';
import type { HealthResponse } from '../shared/types.js';

export function TopBar({
  breadcrumbs,
  health,
  onOpenMobileNav,
  onPrimaryAction,
}: {
  breadcrumbs: string[];
  health: HealthResponse | null;
  onOpenMobileNav: () => void;
  onPrimaryAction: () => void;
}) {
  const scannerText = !health
    ? 'Checking scanner'
    : health.scanner.healthState === 'healthy'
    ? `Checkov ${health.scanner.version ?? 'online'}`
    : health.scanner.healthState === 'auth_failed'
    ? 'Scanner auth failed'
    : health.scanner.healthState === 'not_configured'
    ? 'Scanner not configured'
    : 'Scanner unreachable';

  const aiText = !health
    ? ''
    : health.ai.configured
    ? 'Gemini ready'
    : 'AI key not set';

  return (
    <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-8 shrink-0 no-print">
      {/* Zone 1: Mobile menu + Breadcrumb trail */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          className="lg:hidden p-2 -ml-2 rounded-md text-slate-600 hover:bg-slate-100"
          aria-label="Open navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>
        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0 truncate">
          {breadcrumbs.map((crumb, index) => (
            <span key={`${crumb}-${index}`} className="flex items-center gap-2 min-w-0">
              {index > 0 && <span className="text-slate-300">/</span>}
              <span
                className={`truncate ${
                  index === breadcrumbs.length - 1
                    ? 'font-semibold text-slate-900'
                    : 'text-slate-500'
                }`}
              >
                {crumb}
              </span>
            </span>
          ))}
        </nav>
      </div>

      {/* Zone 2: Clean unboxed service readiness text */}
      <div className="hidden md:flex items-center gap-2 text-xs text-slate-500 whitespace-nowrap shrink-0">
        <span className={health?.scanner.status === 'online' ? 'text-[#15803D] font-medium' : 'text-[#B91C1C] font-medium'}>
          {scannerText}
        </span>
        {aiText && (
          <>
            <span aria-hidden="true">·</span>
            <span>{aiText}</span>
          </>
        )}
      </div>

      {/* Zone 3: Single primary action */}
      <div className="shrink-0">
        <button
          type="button"
          onClick={onPrimaryAction}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2563EB] focus-visible:ring-offset-2"
        >
          <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          <span>New Scan</span>
        </button>
      </div>
    </header>
  );
}
