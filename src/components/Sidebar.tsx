import {
  FileBarChart2,
  History,
  LayoutDashboard,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';

export type NavSection =
  | 'dashboard'
  | 'scan'
  | 'history'
  | 'findings'
  | 'cis'
  | 'reports'
  | 'settings';

const NAV_ITEMS: Array<{ id: NavSection; label: string; Icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', Icon: LayoutDashboard },
  { id: 'scan', label: 'New Scan', Icon: ScanSearch },
  { id: 'history', label: 'Scan History', Icon: History },
  { id: 'findings', label: 'Findings', Icon: ShieldAlert },
  { id: 'cis', label: 'CIS Compliance', Icon: ShieldCheck },
  { id: 'reports', label: 'Reports', Icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', Icon: Settings },
];

export function Sidebar({
  active,
  onNavigate,
  mobileOpen,
  onCloseMobile,
  openFindingsCount,
}: {
  active: NavSection;
  onNavigate: (section: NavSection) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  openFindingsCount: number;
}) {
  const navContent = (
    <div className="flex flex-col h-full bg-[#0B1220] text-slate-200 w-64 select-none">
      <div className="flex items-center justify-between h-16 px-5 border-b border-slate-800/80">
        <button
          type="button"
          onClick={() => {
            onNavigate('dashboard');
            onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2563EB] rounded"
        >
          <div className="w-8 h-8 rounded-md bg-[#2563EB] flex items-center justify-center shrink-0">
            <ShieldCheck className="w-4.5 h-4.5 text-white" aria-hidden="true" />
          </div>
          <span className="text-base font-semibold tracking-tight text-white whitespace-nowrap">
            CloudGuard IaC
          </span>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded text-slate-400 hover:text-white hover:bg-slate-800"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Main navigation">
        {NAV_ITEMS.map(({ id, label, Icon }) => {
          const isActive = active === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                onNavigate(id);
                onCloseMobile();
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2563EB] ${
                isActive
                  ? 'bg-[#162033] text-white'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-[#111A2C]'
              }`}
            >
              <span className="flex items-center gap-3">
                <Icon
                  className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#60A5FA]' : 'text-slate-400'}`}
                  aria-hidden="true"
                />
                <span>{label}</span>
              </span>
              {id === 'findings' && openFindingsCount > 0 && (
                <span className="text-xs font-mono tabular-nums text-slate-300">
                  {openFindingsCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="px-5 py-4 border-t border-slate-800/80 text-xs text-slate-400 space-y-1">
        <div className="text-slate-300 font-medium">AWS Terraform v1</div>
        <div>Source code not stored by default</div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop fixed sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r border-slate-900 no-print">
        <div className="sticky top-0 h-screen">{navContent}</div>
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{navContent}</div>
        </div>
      )}
    </>
  );
}
