import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const DEFAULT_LOCAL_SCANNER_PORT = 8001;
const DEFAULT_LOCAL_SCANNER_URL = `http://127.0.0.1:${DEFAULT_LOCAL_SCANNER_PORT}`;

export type BootstrapPhase = 'idle' | 'starting' | 'ready' | 'failed';

export interface ScannerBootstrapState {
  phase: BootstrapPhase;
  message: string | null;
}

const bootstrapState: ScannerBootstrapState = {
  phase: 'idle',
  message: null,
};

let scannerChild: ChildProcess | null = null;
let bootstrapPromise: Promise<void> | null = null;
let shutdownHookRegistered = false;

export function getScannerBootstrapState(): ScannerBootstrapState {
  return { ...bootstrapState };
}

function isLocalDefaultScannerUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return (
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') &&
      Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80)) === DEFAULT_LOCAL_SCANNER_PORT
    );
  } catch {
    return false;
  }
}

async function probeScannerHealth(baseUrl: string): Promise<boolean> {
  const token = process.env.SCANNER_API_TOKEN?.trim();
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  try {
    const res = await fetch(`${baseUrl}/health`, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { status?: string; engine?: string };
    return data.status === 'ok' && data.engine === 'checkov';
  } catch {
    return false;
  }
}

async function hasScannerDeps(pythonBin: string): Promise<boolean> {
  try {
    await execFileAsync(pythonBin, ['-c', 'import fastapi, uvicorn, checkov'], {
      timeout: 8000,
    });
    return true;
  } catch {
    return false;
  }
}

async function findPreinstalledScannerPython(): Promise<string | null> {
  const candidates = [
    process.env.SCANNER_PYTHON_BIN?.trim(),
    path.resolve(process.cwd(), 'scanner-service/.venv/bin/python'),
    '/opt/scanner-venv/bin/python',
  ].filter((c): c is string => Boolean(c));

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    if (await hasScannerDeps(candidate)) {
      return candidate;
    }
  }
  return null;
}

function registerShutdownHook(): void {
  if (shutdownHookRegistered) return;
  shutdownHookRegistered = true;

  const stopChild = () => {
    if (scannerChild && !scannerChild.killed) {
      scannerChild.kill('SIGTERM');
    }
  };

  process.once('SIGTERM', stopChild);
  process.once('SIGINT', stopChild);
  process.once('exit', stopChild);
}

/**
 * Only starts a preinstalled local scanner venv when SCANNER_API_URL is unset
 * or explicitly points to local :8001. Never attempts to spawn local Python when
 * SCANNER_API_URL targets any remote scanner (e.g. Cloud Run or Docker Compose),
 * and never attempts runtime pip installs in Node-only containers.
 */
export function bootstrapLocalScannerIfNeeded(): Promise<void> {
  if (bootstrapPromise) {
    return bootstrapPromise;
  }

  bootstrapPromise = (async () => {
    const configuredUrl = process.env.SCANNER_API_URL?.trim();
    if (configuredUrl && !isLocalDefaultScannerUrl(configuredUrl)) {
      return;
    }

    if (await probeScannerHealth(DEFAULT_LOCAL_SCANNER_URL)) {
      process.env.SCANNER_API_URL = DEFAULT_LOCAL_SCANNER_URL;
      bootstrapState.phase = 'ready';
      bootstrapState.message = null;
      return;
    }

    const scannerServiceDir = path.resolve(process.cwd(), 'scanner-service');
    const mainPyPath = path.join(scannerServiceDir, 'app', 'main.py');
    if (!fs.existsSync(mainPyPath)) {
      return;
    }

    const pythonBin = await findPreinstalledScannerPython();
    if (!pythonBin) {
      return;
    }

    bootstrapState.phase = 'starting';
    bootstrapState.message = 'Starting local Python FastAPI Checkov scanner service...';
    process.env.SCANNER_API_URL = DEFAULT_LOCAL_SCANNER_URL;
    registerShutdownHook();

    const child = spawn(
      pythonBin,
      [
        '-m',
        'uvicorn',
        'app.main:app',
        '--app-dir',
        scannerServiceDir,
        '--host',
        '127.0.0.1',
        '--port',
        String(DEFAULT_LOCAL_SCANNER_PORT),
      ],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          PYTHONUNBUFFERED: '1',
        },
      }
    );

    scannerChild = child;

    child.stderr?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8').trim();
      if (text && (text.includes('ERROR') || text.includes('Traceback'))) {
        console.error(`[scanner] ${text}`);
      }
    });

    child.on('exit', (code, signal) => {
      if (scannerChild === child) {
        scannerChild = null;
      }
      if (bootstrapState.phase !== 'failed') {
        bootstrapState.phase = 'failed';
        bootstrapState.message = `Local Checkov scanner exited (code=${code ?? 'null'}, signal=${
          signal ?? 'null'
        }).`;
      }
    });

    for (let attempt = 0; attempt < 30; attempt += 1) {
      if (scannerChild === null) {
        return;
      }
      if (await probeScannerHealth(DEFAULT_LOCAL_SCANNER_URL)) {
        bootstrapState.phase = 'ready';
        bootstrapState.message = null;
        console.log(`CloudGuard Python Checkov scanner ready on ${DEFAULT_LOCAL_SCANNER_URL}`);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }

    bootstrapState.phase = 'failed';
    bootstrapState.message = 'Local Python Checkov scanner did not become healthy within 15s.';
  })();

  return bootstrapPromise;
}
