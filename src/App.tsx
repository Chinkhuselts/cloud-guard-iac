import { useCallback, useEffect, useState } from 'react';
import { Sidebar, type NavSection } from './components/Sidebar.js';
import { TopBar } from './components/TopBar.js';
import { api } from './lib/api.js';
import type {
  CisBenchmarkVersion,
  DashboardMetrics,
  FindingRecord,
  HealthResponse,
  ScanDetailResponse,
  ScanRecord,
} from './shared/types.js';
import { CisComplianceView } from './views/CisComplianceView.js';
import { DashboardView } from './views/DashboardView.js';
import { FindingDetailView } from './views/FindingDetailView.js';
import { FindingsView } from './views/FindingsView.js';
import { NewScanView } from './views/NewScanView.js';
import { ReportsView } from './views/ReportsView.js';
import { ScanHistoryView } from './views/ScanHistoryView.js';
import { SettingsView } from './views/SettingsView.js';

export default function App() {
  const [section, setSection] = useState<NavSection>('dashboard');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [cisVersion, setCisVersion] = useState<CisBenchmarkVersion>('v1.5.0');

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [selectedScanDetail, setSelectedScanDetail] = useState<ScanDetailResponse | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);

  const [loadingDashboard, setLoadingDashboard] = useState(true);
  const [loadingDemo, setLoadingDemo] = useState(false);

  const ensureGuestSession = useCallback(async () => {
    try {
      await api.getSession();
    } catch {
      await api.initGuestSession();
    }
  }, []);

  const refreshHealth = useCallback(async () => {
    try {
      const h = await api.getHealth();
      setHealth(h);
    } catch {
      setHealth(null);
    }
  }, []);

  const refreshWorkspaceData = useCallback(async () => {
    setLoadingDashboard(true);
    try {
      await ensureGuestSession();
      const [dash, scanList, findingList] = await Promise.all([
        api.getDashboard(cisVersion),
        api.listScans(),
        api.listFindings(),
      ]);
      setMetrics(dash);
      setScans(scanList.scans);
      setFindings(findingList.findings);
    } finally {
      setLoadingDashboard(false);
    }
  }, [cisVersion, ensureGuestSession]);

  useEffect(() => {
    refreshHealth();
    refreshWorkspaceData();
  }, [refreshHealth, refreshWorkspaceData]);

  useEffect(() => {
    if (!health?.scanner.scannerUrlLabel?.includes('(initializing)')) return;
    const timer = window.setInterval(() => {
      void refreshHealth();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [health?.scanner.scannerUrlLabel, refreshHealth]);

  const handleSelectScan = async (scanId: string) => {
    const detail = await api.getScanDetail(scanId);
    setSelectedScanDetail(detail);
    setSelectedFinding(null);
    setSection('history');
  };

  const handleSelectFinding = async (findingId: string) => {
    const existing = findings.find((f) => f.id === findingId);
    if (existing) {
      setSelectedFinding(existing);
    } else {
      const res = await api.getFinding(findingId);
      setSelectedFinding(res.finding);
    }
  };

  const handleFindingUpdated = (updated: FindingRecord) => {
    setSelectedFinding(updated);
    setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
    refreshWorkspaceData();
  };

  const handleDeleteScan = async (scanId: string) => {
    await api.deleteScan(scanId);
    if (selectedScanDetail?.scan.id === scanId) {
      setSelectedScanDetail(null);
    }
    await refreshWorkspaceData();
  };

  const handleLoadDemo = async () => {
    setLoadingDemo(true);
    try {
      const res = await api.loadDemoScan(cisVersion);
      await refreshWorkspaceData();
      await handleSelectScan(res.scan.id);
    } finally {
      setLoadingDemo(false);
    }
  };

  const handleNavigate = (next: NavSection) => {
    setSelectedFinding(null);
    setSection(next);
  };

  const breadcrumbs = (() => {
    if (selectedFinding) {
      return ['CloudGuard IaC', 'Findings', selectedFinding.checkId];
    }
    const labels: Record<NavSection, string> = {
      dashboard: 'Dashboard',
      scan: 'New Scan',
      history: 'Scan History',
      findings: 'Findings',
      cis: 'CIS Compliance',
      reports: 'Reports',
      settings: 'Settings',
    };
    return ['CloudGuard IaC', labels[section]];
  })();

  const openFindingsCount = findings.filter(
    (f) => f.workflowStatus === 'Open' || f.workflowStatus === 'In Progress'
  ).length;

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-[#0F172A]">
      <Sidebar
        active={selectedFinding ? 'findings' : section}
        onNavigate={handleNavigate}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        openFindingsCount={openFindingsCount}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          breadcrumbs={breadcrumbs}
          health={health}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onPrimaryAction={() => handleNavigate('scan')}
        />

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
          {selectedFinding ? (
            <FindingDetailView
              finding={selectedFinding}
              aiConfigured={Boolean(health?.ai.configured)}
              onBack={() => setSelectedFinding(null)}
              onFindingUpdated={handleFindingUpdated}
            />
          ) : section === 'dashboard' ? (
            <DashboardView
              metrics={metrics}
              loading={loadingDashboard}
              health={health}
              onNavigateScan={() => handleNavigate('scan')}
              onSelectScan={handleSelectScan}
              onLoadDemo={handleLoadDemo}
              loadingDemo={loadingDemo}
            />
          ) : section === 'scan' ? (
            <NewScanView
              cisVersion={cisVersion}
              onCisVersionChange={setCisVersion}
              health={health}
              onScanComplete={() => refreshWorkspaceData()}
              onSelectFinding={handleSelectFinding}
              onLoadDemo={handleLoadDemo}
            />
          ) : section === 'history' ? (
            <ScanHistoryView
              scans={scans}
              selectedDetail={selectedScanDetail}
              onSelectScan={handleSelectScan}
              onDeleteScan={handleDeleteScan}
              onSelectFinding={handleSelectFinding}
              onNavigateScan={() => handleNavigate('scan')}
            />
          ) : section === 'findings' ? (
            <FindingsView
              findings={findings}
              onSelectFinding={handleSelectFinding}
              onNavigateScan={() => handleNavigate('scan')}
            />
          ) : section === 'cis' ? (
            <CisComplianceView
              cisVersion={cisVersion}
              onCisVersionChange={setCisVersion}
              findings={findings}
            />
          ) : section === 'reports' ? (
            <ReportsView scans={scans} />
          ) : (
            <SettingsView
              cisVersion={cisVersion}
              onCisVersionChange={setCisVersion}
              health={health}
              onRefreshHealth={refreshHealth}
            />
          )}
        </main>
      </div>
    </div>
  );
}
