import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ROUTES } from '../src/lib/routes.js';

const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
const page = await readFile(new URL('../src/pages/OneWaySafety.jsx', import.meta.url), 'utf8');

test('Feature 13 is registered at its dedicated protected route and navigation entry', () => {
  assert.ok(app.includes(`path: ROUTES.feature13`));
  assert.match(app, /<OneWaySafety\s*\/>/);
  assert.ok(shell.includes(`to: ROUTES.feature13, label: 'One-Way Safety Verification'`));
  assert.match(app, /path: '\/admin\/dashboard', element: <ProtectedRoute requiredRole="admin"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/dashboard', element: <ProtectedRoute requiredRole="analyst"><Dashboard \/><\/ProtectedRoute>/);
  assert.doesNotMatch(shell, /Breadcrumb|NAV_GROUPS|RoleNavigation/);
});

test('verification execution and hardware mutations require explicit administrator actions', () => {
  assert.match(page, /isAdmin\s*&&\s*<form onSubmit=\{runVerification\}/);
  assert.match(page, /api\.post\(`\$\{ROOT\}\/verify`/);
  assert.match(page, /api\.post\(`\$\{ROOT\}\/hardware\/evidence`/);
  assert.match(page, /api\.post\(`\$\{ROOT\}\/hardware\/evidence\/\$\{evidenceId\}\/review`/);
  assert.doesNotMatch(page, /useEffect\([\s\S]{0,180}api\.post\(`\$\{ROOT\}\/verify`/);
});

test('unverified states and the physical-isolation disclaimer remain visible in the page', () => {
  assert.match(page, /VERIFICATION_NOT_RUN/);
  assert.match(page, /NOT_TESTED/);
  assert.match(page, /INCONCLUSIVE/);
  assert.match(page, /Software-level verification is not independent proof of physical data-diode isolation or hardware certification\./);
  for (const section of [
    'Safety Overview', 'Architecture and Trust Boundaries', 'Outbound Communication Audit',
    'Packet Transmission Audit', 'Configuration Verification', 'Replay and Ingestion Safety',
    'Component-Level Verification', 'Hardware Data-Diode Verification', 'Verification History', 'Final Safety Report',
  ]) assert.ok(page.includes(section), `missing UI section: ${section}`);
});
