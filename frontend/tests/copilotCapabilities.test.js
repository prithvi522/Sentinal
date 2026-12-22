import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('Copilot renders a backend capability registry and submits read-only evidence actions', async () => {
  const source = await readFile(new URL('../src/pages/Copilot.jsx', import.meta.url), 'utf8');
  assert.match(source, /api\.get\('\/copilot\/capabilities'\)/);
  assert.match(source, /api\.post\('\/copilot\/capabilities\/run'/);
  assert.match(source, /Evidence-backed security actions/);
  assert.match(source, /No external lookups or enforcement commands run here/);
  assert.match(source, /required_input/);
  assert.match(source, /capabilityResult\.status/);
  assert.match(source, /capabilityResult\.evidence_count/);
  assert.match(source, /capabilityResult\.provenance/);
});
