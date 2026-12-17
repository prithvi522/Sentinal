import test from 'node:test';
import assert from 'node:assert/strict';
import { detectionConfigurationGuides } from '../src/lib/detectionConfigurationGuides.js';

test('Features 3–8 have schema-backed, non-defaulting threshold explanations', () => {
  for (const feature of ['ddos', 'recon', 'botnet', 'dns', 'encrypted', 'exfil']) {
    const guide = detectionConfigurationGuides[feature];
    assert.ok(guide?.title);
    assert.ok(guide.note.length > 30);
    assert.ok(guide.items.length > 0);
    const fields = new Set();
    for (const [field, schemaRange, explanation] of guide.items) {
      assert.ok(field && schemaRange && explanation);
      assert.equal(fields.has(field), false, `${feature}: duplicate guide field ${field}`);
      fields.add(field);
    }
  }
  assert.match(detectionConfigurationGuides.ddos.note, /metrics_publish_interval_packets/);
  assert.match(detectionConfigurationGuides.exfil.note, /protected CIDRs/);
  assert.match(detectionConfigurationGuides.encrypted.note, /No payload decryption/);
});
