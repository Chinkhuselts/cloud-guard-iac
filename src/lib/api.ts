import type {
  AiAnalysisResult,
  CisBenchmarkVersion,
  CisMappingEntry,
  DashboardMetrics,
  FindingRecord,
  HealthResponse,
  RedactionPreview,
  ScanComparisonResponse,
  ScanDetailResponse,
  ScanRecord,
  SessionStatusResponse,
  WorkflowStatus,
} from '../shared/types.js';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers ?? undefined);
  if (!headers.has('X-Requested-With')) {
    headers.set('X-Requested-With', 'CloudGuard-SPA');
  }
  const res = await fetch(url, {
    ...init,
    credentials: 'same-origin',
    headers,
  });
  const contentType = res.headers.get('content-type') ?? '';
  const text = await res.text();
  const trimmed = text.trim();

  if (
    contentType.includes('text/html') ||
    trimmed.startsWith('<!doctype') ||
    trimmed.startsWith('<!DOCTYPE') ||
    trimmed.startsWith('<html')
  ) {
    throw new Error(
      `API endpoint "${url}" returned HTML instead of JSON (HTTP ${res.status}). Ensure the Node.js server (tsx server.ts) is handling /api requests.`
    );
  }

  let data: unknown = null;
  try {
    data = trimmed ? JSON.parse(trimmed) : null;
  } catch {
    throw new Error(
      `Unexpected non-JSON response from "${url}" (HTTP ${res.status}, content-type: ${contentType || 'unknown'}).`
    );
  }

  if (!res.ok) {
    const errObj = (data && typeof data === 'object' ? data : {}) as {
      error?: string;
      scannerUnavailable?: boolean;
    };
    const err = new Error(errObj.error ?? `Request failed with status ${res.status}`);
    (err as Error & { status?: number; scannerUnavailable?: boolean }).status = res.status;
    (err as Error & { scannerUnavailable?: boolean }).scannerUnavailable = Boolean(
      errObj.scannerUnavailable
    );
    throw err;
  }

  if (data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string') {
    const errObj = data as { error: string; scannerUnavailable?: boolean };
    const err = new Error(errObj.error);
    (err as Error & { status?: number; scannerUnavailable?: boolean }).status = res.status;
    (err as Error & { scannerUnavailable?: boolean }).scannerUnavailable = Boolean(
      errObj.scannerUnavailable
    );
    throw err;
  }

  return data as T;
}

export const api = {
  getSession(): Promise<SessionStatusResponse> {
    return requestJson<SessionStatusResponse>('/api/session');
  },

  initGuestSession(): Promise<SessionStatusResponse> {
    return requestJson<SessionStatusResponse>('/api/session', { method: 'POST' });
  },

  getHealth(): Promise<HealthResponse> {
    return requestJson<HealthResponse>('/api/health');
  },

  getDashboard(cisVersion: CisBenchmarkVersion): Promise<DashboardMetrics> {
    return requestJson<DashboardMetrics>(`/api/dashboard?cisVersion=${encodeURIComponent(cisVersion)}`);
  },

  getFixture(name: 'insecure-aws' | 'secure-aws'): Promise<{
    name: string;
    fileName: string;
    content: string;
  }> {
    return requestJson(`/api/fixtures/${name}`);
  },

  loadDemoScan(cisVersion: CisBenchmarkVersion): Promise<{ scan: ScanRecord }> {
    return requestJson<{ scan: ScanRecord }>('/api/demo/load', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cisVersion }),
    });
  },

  async runScan(params: {
    projectName: string;
    cisVersion: CisBenchmarkVersion;
    hclCode?: string;
    files?: File[];
  }): Promise<ScanDetailResponse> {
    const form = new FormData();
    form.append('projectName', params.projectName);
    form.append('cisVersion', params.cisVersion);
    if (params.hclCode && params.hclCode.trim()) {
      form.append('hclCode', params.hclCode);
    }
    for (const file of params.files ?? []) {
      form.append('files', file);
    }
    const result = await requestJson<ScanDetailResponse>('/api/scans', {
      method: 'POST',
      body: form,
    });
    if (
      !result ||
      typeof result !== 'object' ||
      !result.scan ||
      !Array.isArray(result.findings) ||
      !Array.isArray(result.passedChecks) ||
      !Array.isArray(result.issues)
    ) {
      throw new Error('Scanner API returned an incomplete scan payload.');
    }
    return result;
  },

  listScans(): Promise<{ scans: ScanRecord[] }> {
    return requestJson<{ scans: ScanRecord[] }>('/api/scans');
  },

  getScanDetail(scanId: string): Promise<ScanDetailResponse> {
    return requestJson<ScanDetailResponse>(`/api/scans/${encodeURIComponent(scanId)}`);
  },

  deleteScan(scanId: string): Promise<{ deleted: boolean }> {
    return requestJson<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
    });
  },

  compareScans(baseId: string, targetId: string): Promise<ScanComparisonResponse> {
    return requestJson<ScanComparisonResponse>(
      `/api/scans/compare?baseId=${encodeURIComponent(baseId)}&targetId=${encodeURIComponent(targetId)}`
    );
  },

  listFindings(filters?: {
    scanId?: string;
    severity?: string;
    status?: string;
    search?: string;
  }): Promise<{ findings: FindingRecord[] }> {
    const params = new URLSearchParams();
    if (filters?.scanId) params.set('scanId', filters.scanId);
    if (filters?.severity) params.set('severity', filters.severity);
    if (filters?.status) params.set('status', filters.status);
    if (filters?.search) params.set('search', filters.search);
    const qs = params.toString();
    return requestJson<{ findings: FindingRecord[] }>(`/api/findings${qs ? `?${qs}` : ''}`);
  },

  getFinding(findingId: string): Promise<{ finding: FindingRecord }> {
    return requestJson<{ finding: FindingRecord }>(`/api/findings/${encodeURIComponent(findingId)}`);
  },

  updateFinding(
    findingId: string,
    payload: { workflowStatus: WorkflowStatus; remediationNotes: string }
  ): Promise<{ finding: FindingRecord }> {
    return requestJson<{ finding: FindingRecord }>(
      `/api/findings/${encodeURIComponent(findingId)}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    );
  },

  previewRedaction(snippet: string): Promise<RedactionPreview> {
    return requestJson<RedactionPreview>('/api/ai/preview-redaction', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ snippet }),
    });
  },

  analyzeFinding(payload: {
    findingId: string;
    consentConfirmed: boolean;
    snippet?: string;
  }): Promise<{ analysis: AiAnalysisResult }> {
    return requestJson<{ analysis: AiAnalysisResult }>('/api/ai/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  getCisCatalogue(version: CisBenchmarkVersion): Promise<{
    versions: Array<{
      version: CisBenchmarkVersion;
      label: string;
      releaseNotes: string;
      benchmarkUrl: string;
    }>;
    activeVersion: CisBenchmarkVersion;
    entries: CisMappingEntry[];
  }> {
    return requestJson(`/api/cis?version=${encodeURIComponent(version)}`);
  },
};
