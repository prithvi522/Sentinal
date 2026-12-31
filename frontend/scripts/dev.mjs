import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(scriptDir, '..');
const backendDir = path.resolve(frontendDir, '..', 'backend');
const frontendPort = Number(process.env.SENTINEL_FRONTEND_PORT || 5175);
const backendPort = Number(process.env.SENTINEL_BACKEND_PORT || 8001);
const ingestionHealthPath = '/api/v1/unidirectional/captures/health';
const viteEntryPoint = path.join(frontendDir, 'node_modules', 'vite', 'bin', 'vite.js');

const pythonCandidates = [
  path.join(backendDir, '.venv', 'Scripts', 'python.exe'),
  path.join(backendDir, '.venv', 'bin', 'python'),
  'python',
].filter((candidate) => candidate === 'python' || existsSync(candidate));

const python = pythonCandidates.find((candidate) =>
  spawnSync(candidate, ['-c', 'import fastapi,uvicorn,sqlalchemy'], { stdio: 'ignore' }).status === 0
);

function portInUse(port) {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(true));
    probe.listen(port, '127.0.0.1', () => probe.close(() => resolve(false)));
  });
}

async function hasExpectedBackend() {
  try {
    const response = await fetch(`http://127.0.0.1:${backendPort}/openapi.json`, {
      signal: AbortSignal.timeout(2500),
      cache: 'no-store',
    });
    if (!response.ok) return false;
    const schema = await response.json();
    return schema?.info?.title === 'SentinelAI OS'
      && Boolean(schema?.paths?.[ingestionHealthPath]?.get);
  } catch {
    return false;
  }
}

async function waitForBackend(child, timeoutMs = 30000) {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if (child.exitCode !== null) {
      throw new Error(`Backend exited before becoming ready (exit ${child.exitCode}).`);
    }
    if (await hasExpectedBackend()) return;
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  throw new Error(`SentinelAI API did not become ready on port ${backendPort}.`);
}

async function existingFrontendIsThisApp() {
  try {
    const response = await fetch(`http://127.0.0.1:${frontendPort}/`, {
      signal: AbortSignal.timeout(2500),
      cache: 'no-store',
    });
    if (!response.ok) return false;
    const html = await response.text();
    if (!html.includes('<title>SentinelAI OS</title>')) return false;
    const client = await fetch(`http://127.0.0.1:${frontendPort}/@vite/client`, {
      signal: AbortSignal.timeout(2500),
      cache: 'no-store',
    });
    if (!client.ok) return false;
    return (await client.text()).includes('createHotContext');
  } catch {
    return false;
  }
}

let backendProcess = null;
let viteProcess = null;
let stopping = false;

function stopChildren() {
  if (viteProcess && viteProcess.exitCode === null) viteProcess.kill();
  if (backendProcess && backendProcess.exitCode === null) backendProcess.kill();
}

async function main() {
  if (!python) {
    throw new Error('No usable Python environment found. Install backend requirements first.');
  }
  if (!existsSync(viteEntryPoint)) {
    throw new Error('Vite is not installed in frontend/node_modules. Run npm install in frontend first.');
  }

  if (await portInUse(backendPort)) {
    if (!await hasExpectedBackend()) {
      throw new Error(`Port ${backendPort} is occupied by a service without the SentinelAI ingestion API. Stop that service or set SENTINEL_BACKEND_PORT to the approved backend port.`);
    }
    console.log(`Using existing SentinelAI backend at http://127.0.0.1:${backendPort}`);
  } else {
    console.log(`Starting SentinelAI backend at http://127.0.0.1:${backendPort}...`);
    backendProcess = spawn(python, [
      '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(backendPort),
    ], { cwd: backendDir, stdio: 'inherit' });
    await waitForBackend(backendProcess);
  }

  if (await portInUse(frontendPort)) {
    if (await existingFrontendIsThisApp()) {
      console.log(`SentinelAI frontend is already running at http://127.0.0.1:${frontendPort}/`);
      return;
    }
    throw new Error(`Frontend port ${frontendPort} is already in use. Stop its owner before starting SentinelAI.`);
  }

  console.log(`Starting SentinelAI frontend at http://127.0.0.1:${frontendPort}/...`);
  viteProcess = spawn(process.execPath, [
    viteEntryPoint,
    '--host', '127.0.0.1',
    '--port', String(frontendPort),
    '--strictPort',
    '--bypass-lock',
  ], {
    cwd: frontendDir,
    stdio: 'inherit',
    env: {
      ...process.env,
      SENTINEL_BACKEND_PORT: String(backendPort),
      SENTINEL_FRONTEND_PORT: String(frontendPort),
    },
  });

  viteProcess.once('error', (error) => {
    console.error(`Could not start Vite: ${error.message}`);
    stopping = true;
    stopChildren();
    process.exitCode = 1;
  });

  viteProcess.once('exit', (code, signal) => {
    if (stopping) return;
    stopping = true;
    if (backendProcess && backendProcess.exitCode === null) backendProcess.kill();
    process.exitCode = signal ? 1 : (code ?? 0);
  });
}

process.on('SIGINT', () => {
  if (stopping) return;
  stopping = true;
  stopChildren();
  process.exitCode = 130;
});

process.on('SIGTERM', () => {
  if (stopping) return;
  stopping = true;
  stopChildren();
  process.exitCode = 143;
});

main().catch((error) => {
  console.error(`Development startup failed: ${error.message}`);
  stopping = true;
  stopChildren();
  process.exitCode = 1;
});
