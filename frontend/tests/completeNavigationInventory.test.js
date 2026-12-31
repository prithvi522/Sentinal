import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { FEATURE_ROUTES, ROUTES } from '../src/lib/routes.js';

const originalLiteralRoutes = [
  '/', '/login', '/register', '/analyst', '/prompt-firewall', '/vulnerability-intelligence',
  '/live-attack-feed', '/attack-simulator', '/phishing-detector', '/log-analyzer',
  '/malware-analyzer', '/threat-map', '/command-center', '/new-ui', '/unidirectional',
  '/admin/users', '/admin/network-management', '/admin/detection-management', '/admin/audit-logs',
  '/analyst/live-monitoring', '/analyst/security-alerts', '/analyst/network-analysis',
  '/analyst/incidents', '/analyst/investigation', '/analyst/reports',
  '/voice-assistant', '/soc-activity-feed', '/integrity-monitor', '/lockdown-mode',
  '/threat-prediction', '/ai-recommendations', '/threat-intel', '/terminal-console',
  '/threat-hunter', '/incident-response', '/copilot',
];

const featureComponentNames = [
  'TrafficIngestion', 'NetworkFeatures', 'DdosDetection', 'ReconDetection', 'BotnetDetection',
  'DnsDetection', 'EncryptedTraffic', 'ExfiltrationDetection', 'AiMlEngine', 'SihThreatIntelligence',
  'IncidentManagement', 'PerformanceEvaluation', 'OneWaySafety',
];

function literalRoutePaths(source) {
  return [...source.matchAll(/path: '([^']+)'/g)].map((match) => match[1]);
}

function routeKeys(source) {
  return [...source.matchAll(/path: ROUTES\.([A-Za-z0-9_]+)/g)].map((match) => match[1]);
}

test('existing public, role and module routes remain registered', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const registered = literalRoutePaths(app);
  for (const path of originalLiteralRoutes) assert.ok(registered.includes(path), `missing route ${path}`);
  for (const name of ['adminAiMl', 'adminThreatIntelligence', 'adminIncidentManagement', 'adminPerformance', 'adminSafetyVerification']) {
    assert.ok(routeKeys(app).includes(name), `missing administrator route ${name}`);
  }
  assert.equal(registered.filter((path) => path === '/').length, 1, 'root landing route must not be duplicated');
  assert.match(app, /path: '\/admin\/dashboard', element: <ProtectedRoute requiredRole="admin"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/dashboard', element: <ProtectedRoute requiredRole="analyst"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/legacy-dashboard', element: <ProtectedRoute><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/', element: <PortalLanding \/>/);
  assert.match(app, /path: '\*', element: <Navigate to='\/' replace \/>/, 'existing unknown-route fallback remains');
});

test('Features 1–13 use one canonical path for route registration and flat navigation', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const portal = await readFile(new URL('../src/lib/portalNavigation.js', import.meta.url), 'utf8');
  const registeredKeys = routeKeys(app);
  const shellKeys = [...shell.matchAll(/to: ROUTES\.(feature\d+)/g)].map((match) => match[1]);

  FEATURE_ROUTES.forEach((feature) => {
    const key = `feature${feature.feature}`;
    assert.equal(ROUTES[key], feature.path, `canonical path changed for Feature ${feature.feature}`);
    assert.equal(registeredKeys.filter((item) => item === key).length, 1, `route must be registered once: ${key}`);
    assert.equal(shellKeys.filter((item) => item === key).length, 1, `flat nav must link once: ${key}`);
    assert.ok(portal.includes(`to: ROUTES.${key}`), `portal navigation is missing Feature ${feature.feature}`);
    assert.ok(app.includes(`<${featureComponentNames[feature.feature - 1]} />`), `wrong page for Feature ${feature.feature}`);
  });
  assert.ok(routeKeys(app).includes('featureDemos'), 'Feature Demo Center route is registered');
});

test('every flat sidebar target resolves and no sidebar target is duplicated', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const navSource = shell.match(/const navItems = \[([\s\S]*?)\n\];/)?.[1];
  assert.ok(navSource, 'flat navItems list is present');
  const literalTargets = [...navSource.matchAll(/to: '([^']+)'/g)].map((match) => match[1]);
  const constantKeys = [...navSource.matchAll(/to: ROUTES\.([A-Za-z0-9_]+)/g)].map((match) => match[1]);
  const targets = [...literalTargets, ...constantKeys.map((key) => ROUTES[key])];
  const registered = new Set([
    ...literalRoutePaths(app),
    ...routeKeys(app).map((key) => ROUTES[key]),
  ]);
  for (const path of targets) assert.ok(registered.has(path), `sidebar target has no route: ${path}`);
  assert.equal(new Set(targets).size, targets.length, 'sidebar destinations must not be duplicated');
  assert.equal((navSource.match(/roleRoute: 'dashboard'/g) || []).length, 1, 'dashboard nav remains role-specific');
  assert.match(shell, /overflow-x-auto lg:hidden/);
  assert.doesNotMatch(shell, /visibleNavItems\.slice\(0,\s*5\)/, 'compact navigation must not hide routes after the first five');
  assert.match(shell, /disabled=\{!moduleRouteFor\(module\.module, dashboardPath\)\}/);
  assert.match(shell, /No route is registered for/);
  assert.match(shell, /ref=\{mainHeaderRef\} className="sticky top-0/);
  assert.match(shell, /initialContentPosition/);
  assert.match(shell, /ref=\{routeContentRef\}/);
});

test('administrator-only operations and analyst-only pages retain role protection', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const dashboard = await readFile(new URL('../src/pages/Dashboard.jsx', import.meta.url), 'utf8');
  const voice = await readFile(new URL('../src/pages/VoiceAssistant.jsx', import.meta.url), 'utf8');
  const recommendations = await readFile(new URL('../src/pages/AIRecommendations.jsx', import.meta.url), 'utf8');
  const adminOnlyPaths = [
    '/attack-simulator', '/lockdown-mode', '/terminal-console',
    '/admin/users', '/admin/network-management', '/admin/detection-management', '/admin/audit-logs',
  ];
  for (const path of adminOnlyPaths) {
    assert.match(shell, new RegExp(`to: '${path.replaceAll('/', '\\/')}'.*adminOnly: true`), `${path} is administrator-only`);
  }
  assert.match(shell, /to: ROUTES\.unidirectionalConsole, label: 'Unidirectional Defense'.*adminOnly: true/);
  for (const path of ['/analyst/live-monitoring', '/analyst/security-alerts']) {
    assert.match(shell, new RegExp(`to: '${path.replaceAll('/', '\\/')}'.*analystOnly: true`));
    assert.match(app, new RegExp(`path: '${path.replaceAll('/', '\\/')}'[^\\n]*requiredRole="analyst"`));
  }
  assert.match(shell, /to: ROUTES\.analystDetectionManagement, label: 'Detector Readiness'.*analystOnly: true/);
  assert.match(app, /path: ROUTES\.analystDetectionManagement, element: <ProtectedRoute requiredRole="analyst"><DetectionManagementHub \/><\/ProtectedRoute>/);
  assert.match(shell, /\(!item\.adminOnly \|\| isAdmin\)/);
  assert.match(shell, /\(!item\.analystOnly \|\| user\?\.role === 'analyst'\)/);
  assert.match(shell, /\{isAdmin && \(/, 'lockdown action remains hidden from analysts');
  assert.match(dashboard, /const isAdmin = user\?\.role === 'admin'/);
  assert.match(voice, /ANALYST_COMMANDS = COMMANDS\.filter\(\(command\) => command\.action !== 'lockdown'\)/);
  assert.match(recommendations, /Administrator access is required to change security mode\./);
});

test('feature routes are direct router entries and are not dashboard redirects', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /createBrowserRouter\(/);
  for (const feature of FEATURE_ROUTES) {
    const key = `feature${feature.feature}`;
    const line = app.split('\n').find((item) => item.includes(`path: ROUTES.${key}`));
    assert.ok(line?.includes('<ProtectedRoute'), `${key} keeps route-level authentication`);
    assert.ok(!line.includes('<Navigate'), `${key} does not redirect to a dashboard`);
  }
});
