import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(scriptDir, '..');
const windowsPython = path.join(backendDir, '.venv', 'Scripts', 'python.exe');
const unixPython = path.join(backendDir, '.venv', 'bin', 'python');
const candidates = [
  existsSync(windowsPython) ? windowsPython : null,
  existsSync(unixPython) ? unixPython : null,
  'python',
].filter(Boolean);

const python = candidates.find((candidate) =>
  spawnSync(candidate, ['-c', 'import fastapi,uvicorn,sqlalchemy'], { stdio: 'ignore' }).status === 0
);

if (!python) {
  console.error('No usable Python environment found. Install backend requirements first.');
  process.exit(1);
}

const child = spawn(python, [
  '-m',
  'uvicorn',
  'app.main:app',
  '--reload',
  '--host',
  '127.0.0.1',
  '--port',
  process.env.SENTINEL_BACKEND_PORT || '8001',
], {
  cwd: backendDir,
  stdio: 'inherit',
});

child.on('exit', (code, signal) => {
  if (signal) process.exit(1);
  process.exit(code ?? 0);
});
