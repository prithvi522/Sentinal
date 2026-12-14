import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

let port = Number(process.env.SENTINEL_FRONTEND_PORT || 5173);
let backendPort = Number(process.env.SENTINEL_BACKEND_PORT || 8000);
const ingestionHealthPath = `/api/v1/unidirectional/captures/health`;
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..', '..');
const backendDir = path.join(repoRoot, 'backend');
const backendPython = path.join(
  backendDir,
  '.venv',
  process.platform === 'win32' ? 'Scripts' : 'bin',
  process.platform === 'win32' ? 'python.exe' : 'python',
);
const viteEntryPoint = path.join(
  scriptDir,
  '..',
  'node_modules',
  'vite',
  'bin',
  'vite.js',
);

function getOwningProcessId(targetPort) {
  try {
    const output = execFileSync('powershell', [
      '-NoProfile',
      '-Command',
      `Get-NetTCPConnection -LocalPort ${targetPort} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty OwningProcess`,
    ], { encoding: 'utf8' }).trim();

    if (output) {
      const parsed = Number.parseInt(output, 10);
      if (!Number.isNaN(parsed)) return parsed;
    }
  } catch {
    // Fall back to netstat where the TCP cmdlets are unavailable.
  }

  try {
    const lines = execFileSync('netstat', ['-ano'], { encoding: 'utf8' }).split(/\r?\n/);
    const line = lines.find((entry) => {
      const columns = entry.trim().split(/\s+/);
      return columns[0] === 'TCP' && columns[1]?.endsWith(`:${targetPort}`) && columns[3] === 'LISTENING';
    });
    if (!line) return null;
    const parsed = Number.parseInt(line.trim().split(/\s+/).at(-1), 10);
    return Number.isNaN(parsed) ? null : parsed;
  } catch {
    return null;
  }
}

async function isViteProcess(pid) {
  try {
    const processName = execFileSync('powershell', [
      '-NoProfile',
      '-Command',
      `(Get-Process -Id ${pid} -ErrorAction Stop).ProcessName`,
    ], { encoding: 'utf8' }).trim();

    if (processName.toLowerCase() !== 'node') return false;
    const response = await fetch(`http://127.0.0.1:${port}/@vite/client`, { cache: 'no-store' });
    if (!response.ok) return false;
    return (await response.text()).includes('createHotContext');
  } catch {
    return false;
  }
}

function stopProcess(pid) {
  execFileSync('taskkill', ['/PID', String(pid), '/F'], { stdio: 'ignore' });
}

function useFallbackBackendPort(reason) {
  for (let candidate = 8001; candidate <= 8010; candidate += 1) {
    if (!getOwningProcessId(candidate)) {
      backendPort = candidate;
      process.env.SENTINEL_BACKEND_PORT = String(candidate);
      console.warn(`${reason} Starting this checkout's backend on port ${candidate}; Vite will proxy to it.`);
      return;
    }
  }
  throw new Error(`${reason} No free backend port was found between 8001 and 8010.`);
}

function sleep(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function hasTrafficIngestionRoute() {
  try {
    const response = await fetch(`http://127.0.0.1:${backendPort}/openapi.json`, { cache: 'no-store' });
    if (!response.ok) return false;
    const schema = await response.json();
    return Boolean(schema?.paths?.[ingestionHealthPath]?.get);
  } catch {
    return false;
  }
}

async function waitForHealth(url, timeoutMs = 30000) {
  const startedAt = Date.now();

  while (Date.now() - startedAt < timeoutMs) {
    try {
      const response = await fetch(url, { cache: 'no-store' });
      if (response.ok) {
        if (await hasTrafficIngestionRoute()) {
          return true;
        }
      }
    } catch {
      // keep polling until the backend is ready
    }

    await sleep(300);
  }

  return false;
}

async function startBackendIfNeeded() {
  let response = null;
  try {
    response = await fetch(`http://127.0.0.1:${backendPort}/health`, { cache: 'no-store' });
  } catch {
    // The backend is not responding yet; start it below if the port is free.
  }

  if (response?.ok) {
    if (await hasTrafficIngestionRoute()) {
      return null;
    }

    let serviceTitle = '';
    try {
      const schemaResponse = await fetch(`http://127.0.0.1:${backendPort}/openapi.json`, { cache: 'no-store' });
      if (schemaResponse.ok) {
        const schema = await schemaResponse.json();
        serviceTitle = schema?.info?.title || '';
      }
    } catch {
      // The process will be treated as unknown unless its app title is confirmed.
    }

    const staleBackendPid = getOwningProcessId(backendPort);
    let restartBlocked = serviceTitle !== 'SentinelAI OS' || !staleBackendPid;
    if (!restartBlocked) {
      console.log(`Restarting stale SentinelAI backend on port ${backendPort} (PID ${staleBackendPid})...`);
      try {
        stopProcess(staleBackendPid);
        await sleep(300);
        restartBlocked = Boolean(getOwningProcessId(backendPort));
      } catch {
        restartBlocked = true;
      }
    }
    if (restartBlocked) {
      useFallbackBackendPort(`Port ${backendPort} is serving a backend without the required ingestion route and could not be safely reclaimed.`);
    }
  }

  const backendOwningProcessId = getOwningProcessId(backendPort);
  if (backendOwningProcessId) {
    if (await hasTrafficIngestionRoute()) return null;
    throw new Error(`Backend port ${backendPort} is occupied by PID ${backendOwningProcessId}, and the SentinelAI API routes could not be verified.`);
  }

  if (!path.isAbsolute(backendPython)) {
    throw new Error('Unable to resolve backend Python executable.');
  }

  if (!spawnSyncExists(backendPython)) {
    throw new Error(`Backend Python executable not found: ${backendPython}`);
  }

  console.log(`Starting backend on port ${backendPort}...`);
  const backendProcess = spawn(backendPython, ['-m', 'uvicorn', 'app.main:app', '--reload', '--host', '0.0.0.0', '--port', String(backendPort)], {
    cwd: backendDir,
    stdio: 'inherit',
  });

  const ready = await waitForHealth(`http://127.0.0.1:${backendPort}/health`);
  if (!ready) {
    backendProcess.kill();
    throw new Error(`Backend did not become healthy on port ${backendPort}.`);
  }

  return backendProcess;
}

function spawnSyncExists(executablePath) {
  try {
    execFileSync(executablePath, ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

async function main() {
  const owningProcessId = getOwningProcessId(port);
  if (owningProcessId && await isViteProcess(owningProcessId)) {
    let availablePort = null;
    for (let candidate = port + 1; candidate <= port + 20; candidate += 1) {
      if (!getOwningProcessId(candidate)) {
        availablePort = candidate;
        break;
      }
    }
    if (availablePort === null) {
      throw new Error(`Vite is already using port ${port} (PID ${owningProcessId}); no free development port was found.`);
    }
    console.warn(`Vite is already using port ${port} (PID ${owningProcessId}); starting this checkout on port ${availablePort} without stopping it.`);
    port = availablePort;
    process.env.SENTINEL_FRONTEND_PORT = String(port);
  }

  const backendProcess = await startBackendIfNeeded();
  process.env.SENTINEL_BACKEND_PORT = String(backendPort);

  const child = spawn(process.execPath, [viteEntryPoint, '--host', '--port', String(port), '--strictPort'], {
    stdio: 'inherit',
  });

  const cleanup = () => {
    if (backendProcess && !backendProcess.killed) {
      backendProcess.kill();
    }
  };

  process.on('SIGINT', () => {
    cleanup();
    process.exit(130);
  });

  process.on('SIGTERM', () => {
    cleanup();
    process.exit(143);
  });

  child.on('exit', (code, signal) => {
    cleanup();
    if (signal) {
      process.exit(1);
    }

    process.exit(code ?? 0);
  });
}

await main();
