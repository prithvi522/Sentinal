import test from 'node:test';
import assert from 'node:assert/strict';
import { assembleIntegrityHealth } from '../src/lib/integrityHealth.js';

test('integrity view combines authenticated ingestion and capture measurements', () => {
  const result = assembleIntegrityHealth(
    { status: 'healthy', database: 'healthy', parser: 'available', metadata_storage: 'writable' },
    {
      ui_state: 'WAITING_FOR_TRAFFIC', interface_name: 'approved sensor',
      metrics: { packets_received: 9, packets_validated: 8, queue_drops: 1 },
      passive: { physical_one_way_isolation: 'NOT_VERIFIED_BY_SOFTWARE' },
    },
    { active_worker_count: 0 },
  );
  assert.equal(result.status, 'ready');
  assert.equal(result.capture.interface, 'approved sensor');
  assert.equal(result.capture.records_received, 9);
  assert.equal(result.capture.records_validated, 8);
  assert.equal(result.sih_workers, 0);
  assert.equal(result.physical_one_way_isolation, 'NOT_VERIFIED_BY_SOFTWARE');
});

test('analyst integrity view does not invent admin-only worker counts', () => {
  const result = assembleIntegrityHealth(
    { status: 'healthy', database: 'healthy', parser: 'available', metadata_storage: 'writable' },
    { ui_state: 'STOPPED', metrics: {} },
  );
  assert.equal(result.sih_workers, null);
  assert.equal(result.status, 'ready');
});

test('integrity view reports degraded or unavailable dependencies explicitly', () => {
  assert.equal(assembleIntegrityHealth({ status: 'unavailable', database: 'healthy' }, {}).status, 'degraded');
  assert.equal(assembleIntegrityHealth(null, null).status, 'unavailable');
});
