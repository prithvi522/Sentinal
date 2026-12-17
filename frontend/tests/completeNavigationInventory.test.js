import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const originalRoutes = [
  '/', '/login', '/register', '/analyst', '/prompt-firewall', '/vulnerability-intelligence',
  '/live-attack-feed', '/attack-simulator', '/phishing-detector', '/log-analyzer',
  '/malware-analyzer', '/threat-map', '/command-center', '/new-ui', '/unidirectional',
  '/unidirectional-defense', '/unidirectional-defense/traffic-ingestion',
  '/unidirectional-defense/network-features', '/unidirectional-defense/ddos-detection',
  '/unidirectional-defense/recon-detection', '/unidirectional-defense/botnet-detection',
  '/unidirectional-defense/dns-detection', '/unidirectional-defense/encrypted-traffic',
  '/unidirectional-defense/exfiltration-detection', '/unidirectional-defense/ai-ml-engine',
  '/unidirectional-defense/threat-intelligence', '/unidirectional-defense/incident-management',
  '/unidirectional-defense/performance-evaluation', '/unidirectional-defense/one-way-safety',
  '/voice-assistant', '/soc-activity-feed', '/integrity-monitor', '/lockdown-mode',
  '/threat-prediction', '/ai-recommendations', '/threat-intel', '/terminal-console',
  '/threat-hunter', '/incident-response', '/copilot',
];

const moduleRoutes = [
  '/unidirectional-defense/traffic-ingestion',
  '/unidirectional-defense/network-features',
  '/unidirectional-defense/ddos-detection',
  '/unidirectional-defense/recon-detection',
  '/unidirectional-defense/botnet-detection',
  '/unidirectional-defense/dns-detection',
  '/unidirectional-defense/encrypted-traffic',
  '/unidirectional-defense/exfiltration-detection',
  '/unidirectional-defense/ai-ml-engine',
  '/unidirectional-defense/threat-intelligence',
  '/unidirectional-defense/incident-management',
  '/unidirectional-defense/performance-evaluation',
  '/unidirectional-defense/one-way-safety',
];

test('original routes remain registered and the original page is used for both role dashboards', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const registered = [...app.matchAll(/path: '([^']+)'/g)].map((match) => match[1]);
  for (const path of originalRoutes) assert.ok(registered.includes(path), `missing original route ${path}`);
  assert.equal(registered.filter((path) => path === '/').length, 1, 'root landing route must not be duplicated');
  assert.match(app, /path: '\/admin\/dashboard', element: <ProtectedRoute requiredRole="admin"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/dashboard', element: <ProtectedRoute requiredRole="analyst"><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/legacy-dashboard', element: <ProtectedRoute><Dashboard \/><\/ProtectedRoute>/);
  assert.match(app, /path: '\/', element: <PortalLanding \/>/);
});

test('all Feature 1–13 pages are discoverable in the original navigation and registered', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const registered = new Set([...app.matchAll(/path: '([^']+)'/g)].map((match) => match[1]));
  for (const path of moduleRoutes) {
    assert.ok(shell.includes(`to: '${path}'`), `original flat navigation is missing ${path}`);
    assert.ok(registered.has(path), `missing route ${path}`);
  }
});

test('each static sidebar destination has a route and appears only once', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const navSource = shell.match(/const navItems = \[([\s\S]*?)\n\];/)?.[1];
  assert.ok(navSource, 'original flat navItems list is present');
  const destinations = [...navSource.matchAll(/to: '([^']+)'/g)].map((match) => match[1]);
  const registered = new Set([...app.matchAll(/path: '([^']+)'/g)].map((match) => match[1]));
  for (const path of destinations) assert.ok(registered.has(path), `navigation link has no route: ${path}`);
  assert.equal(new Set(destinations).size, destinations.length, 'sidebar destinations must not be duplicated');
  assert.equal((navSource.match(/roleRoute: 'dashboard'/g) || []).length, 1, 'role-specific dashboards share one dashboard nav item');
});

test('administrator-only operations and analyst-only pages are filtered by current role', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const shell = await readFile(new URL('../src/components/AppShell.jsx', import.meta.url), 'utf8');
  const dashboard = await readFile(new URL('../src/pages/Dashboard.jsx', import.meta.url), 'utf8');
  const voice = await readFile(new URL('../src/pages/VoiceAssistant.jsx', import.meta.url), 'utf8');
  const recommendations = await readFile(new URL('../src/pages/AIRecommendations.jsx', import.meta.url), 'utf8');
  const adminOnlyPaths = [
    '/attack-simulator', '/unidirectional-defense', '/lockdown-mode', '/terminal-console',
    '/admin/users', '/admin/network-management', '/admin/detection-management', '/admin/audit-logs',
  ];
  for (const path of adminOnlyPaths) {
    assert.match(shell, new RegExp(`to: '${path.replaceAll('/', '\\/')}'.*adminOnly: true`), `${path} must be marked administrator-only`);
  }
  for (const path of ['/analyst/live-monitoring', '/analyst/security-alerts']) {
    assert.match(shell, new RegExp(`to: '${path.replaceAll('/', '\\/')}'.*analystOnly: true`), `${path} must be marked analyst-only`);
    assert.match(app, new RegExp(`path: '${path.replaceAll('/', '\\/')}'[^\\n]*requiredRole="analyst"`));
  }
  assert.match(shell, /\(!item\.adminOnly \|\| isAdmin\)/);
  assert.match(shell, /\(!item\.analystOnly \|\| user\?\.role === 'analyst'\)/);
  assert.match(shell, /\{isAdmin && \(/, 'emergency lockdown action must be hidden from analysts');
  assert.match(dashboard, /const isAdmin = user\?\.role === 'admin'/);
  assert.match(voice, /ANALYST_COMMANDS = COMMANDS\.filter\(\(command\) => command\.action !== 'lockdown'\)/);
  assert.match(recommendations, /Administrator access is required to change security mode\./);
});
