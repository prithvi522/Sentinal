import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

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
  assert.match(app, /path: '\/unidirectional-defense\/feature-demos'/);
  assert.match(nav, /to: '\/unidirectional-defense\/feature-demos'/);
  assert.equal((nav.match(/to: '\/unidirectional-defense\/feature-demos'/g) || []).length, 2,
    'Both administrator and analyst portals can navigate to the read-only/results page');
});
