import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ROUTES } from '../src/lib/routes.js';

import {
  dashboardPathForRole,
  loginPathForRole,
  portalLoginPayload,
  roleMatchesPortal,
} from '../src/lib/authPortals.js';

test('authenticated users are routed to the dashboard for their database role', () => {
  assert.equal(dashboardPathForRole('admin'), '/admin/dashboard');
  assert.equal(dashboardPathForRole('analyst'), '/dashboard');
  assert.equal(dashboardPathForRole('unknown'), null);
});

test('login portals accept only their matching role', () => {
  assert.equal(roleMatchesPortal('admin', 'admin'), true);
  assert.equal(roleMatchesPortal('admin', 'analyst'), false);
  assert.equal(roleMatchesPortal('analyst', 'analyst'), true);
  assert.equal(roleMatchesPortal('analyst', 'admin'), false);
  assert.equal(roleMatchesPortal('administrator', 'admin'), false);
});

test('portal login request preserves credentials and names the requested portal', () => {
  const credentials = { email: 'person@example.test', password: 'example-password' };
  assert.deepEqual(portalLoginPayload('admin', credentials), { ...credentials, portal: 'admin' });
  assert.deepEqual(portalLoginPayload('analyst', credentials), { ...credentials, portal: 'analyst' });
  assert.throws(() => portalLoginPayload('root', credentials), TypeError);
});

test('logout/login redirects select a role-specific login route', () => {
  assert.equal(loginPathForRole('admin'), '/admin/login');
  assert.equal(loginPathForRole('analyst'), '/analyst/login');
  assert.equal(loginPathForRole('unknown'), '/');
});

test('router keeps separate login portals and role-guards the restored original dashboard', async () => {
  const source = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(source, /path: '\/'\s*,\s*element: <PortalLanding \/>/);
  assert.match(source, /path: '\/admin\/login'\s*,\s*element: <Login portal="admin" \/>/);
  assert.match(source, /path: '\/analyst\/login'\s*,\s*element: <Login portal="analyst" \/>/);
  assert.match(source, /path: '\/admin\/dashboard'\s*,\s*element: <ProtectedRoute requiredRole="admin"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(source, /path: '\/dashboard'\s*,\s*element: <ProtectedRoute requiredRole="analyst"><Dashboard \/><\/ProtectedRoute>/);
  for (const path of ['/admin/users', '/admin/network-management', '/admin/detection-management', '/admin/audit-logs']) {
    assert.match(source, new RegExp(`path: '${path.replaceAll('/', '\\/')}'[^\\n]*requiredRole="admin"`));
  }
  for (const key of ['adminAiMl', 'adminThreatIntelligence', 'adminIncidentManagement', 'adminPerformance', 'adminSafetyVerification']) {
    assert.ok(source.includes(`path: ROUTES.${key}, element: <ProtectedRoute requiredRole="admin">`), `${key} stays admin-protected`);
    assert.ok(Object.values(ROUTES).includes(ROUTES[key]));
  }
  for (const path of ['/analyst/live-monitoring', '/analyst/security-alerts', '/analyst/network-analysis', '/analyst/incidents', '/analyst/investigation', '/analyst/reports']) {
    assert.match(source, new RegExp(`path: '${path.replaceAll('/', '\\/')}'[^\\n]*requiredRole="analyst"`));
  }
});

test('role-protected routes stay in the auth loading state until initial user hydration finishes', async () => {
  const source = await readFile(new URL('../src/components/ProtectedRoute.jsx', import.meta.url), 'utf8');
  assert.match(source, /if \(loading\) \{\s*setRoleCheckLoading\(true\);\s*setRoleVerifiedUser\(null\);/);
  assert.match(source, /if \(!user\) \{\s*setRoleCheckLoading\(false\);\s*setRoleVerifiedUser\(null\);/);
});

test('role dashboards use the original page and the original flat SentinelAI shell', async () => {
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const dashboard = await readFile(new URL('../src/pages/Dashboard.jsx', import.meta.url), 'utf8');
  assert.match(shell, /const navItems = \[/);
  assert.match(shell, /visibleNavItems\.map\(/);
  assert.match(shell, /group flex items-center gap-3 p-3 rounded-2xl border/);
  assert.doesNotMatch(shell, /Breadcrumb|NAV_GROUPS|RoleNavigation/);
  assert.match(dashboard, /SentinelAI SOC Command Center/);
  assert.match(dashboard, /<KpiCard title="Security Score"/);
  assert.match(dashboard, /<SeverityChart data=\{severityData\} \/>/);
  assert.match(dashboard, /const isAdmin = user\?\.role === 'admin'/);
  assert.match(dashboard, /isAdmin && <div className="glass-card content-surface p-4 flex flex-col/);
  assert.match(shell, /item\.adminOnly \|\| isAdmin/);
  assert.match(shell, /isAdmin && \(/);
});
