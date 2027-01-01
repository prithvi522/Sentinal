import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ROUTES } from '../src/lib/routes.js';

test('Feature Demonstration Center exposes all thirteen examples and persistent demo provenance', async () => {
  const source = await readFile(new URL('../src/pages/FeatureDemos.jsx', import.meta.url), 'utf8');
  const examples = source.match(/\['(?:Passive Traffic|Network Feature|DDoS|Reconnaissance|Botnet|DGA|Encrypted Traffic|Data Exfiltration|Hybrid AI\/ML|Threat Intelligence|Incident Management|Performance Evaluation|One-Way Safety)/g) || [];
  assert.equal(examples.length, 13);
  assert.match(source, /DEMONSTRATION MODE · SYNTHETIC FIXTURES/);
  assert.match(source, /SYNTHETIC_FIXTURE/);
  assert.match(source, /Run All Examples/);
  assert.match(source, /Clear Demo Data/);
  assert.match(source, /Analyst view is read-only/);
  assert.match(source, /api\.post\('\/unidirectional\/demos\/runs'/);
  assert.match(source, /api\.post\(`\/unidirectional\/demos\/runs\/\$\{activeJob\.job_id\}\/cancel`\)/);
  assert.match(source, /api\.delete\('\/unidirectional\/demos\/results'/);
});

test('Feature Demonstration Center route and portal navigation entries are additive', async () => {
  const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
  const nav = await readFile(new URL('../src/lib/portalNavigation.js', import.meta.url), 'utf8');
  assert.ok(app.includes(`path: ROUTES.featureDemos`));
  assert.ok(nav.includes(`to: ROUTES.featureDemos`));
  assert.equal((nav.match(/to: ROUTES\.featureDemos/g) || []).length, 2,
    'Both administrator and analyst portals can navigate to the read-only/results page');
});

test('Unidirectional Defense keeps live capture separate and offers 1x, 5x, and 10x PCAP replay', async () => {
  const source = await readFile(new URL('../src/pages/UnidirectionalTraffic.jsx', import.meta.url), 'utf8');
  assert.match(source, /Administrator access is required to approve an interface and start or stop capture/);
  assert.match(source, /PCAP replay · not a live sensor/);
  assert.match(source, /\[0, 1, 2, 5, 10, 100\]\.map/);
  assert.match(source, /form\.append\('speed', String\(pcapReplaySpeed\)\)/);
  assert.match(source, /message\.type === 'pcap_replay_packet'/);
  assert.match(source, /message\.type === 'pcap_replay_flow_update'/);
  assert.match(source, /message\.channel === 'unidirectional_alert'/);
  assert.match(source, /Feature 3–8 detector alerts · recent WebSocket events/);
  assert.match(source, /alert\.capture_id/);
  assert.match(source, /JSON\.stringify\(alert\.evidence \|\| alert, null, 2\)/);
});
