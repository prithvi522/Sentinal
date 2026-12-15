import assert from 'node:assert/strict';
import test from 'node:test';

import {
  initialReconConfigurationDraft,
  reconConfigurationDraftReducer,
} from '../src/lib/reconConfigurationDraft.js';

const saved = {
  state: 'CONFIGURED',
  configured: true,
  configuration_version: 3,
  configuration: {
    metrics_publish_interval_packets: 250,
    observation_windows_seconds: [1, 5],
    alert_cooldown_seconds: 30,
    deduplication_scope: 'source_destination_category',
    tcp_port_scan: { enabled: true, minimum_packets: 5, minimum_unique_destination_ports: 4, severity: 'HIGH' },
  },
};

function editDraft() {
  let draft = reconConfigurationDraftReducer(initialReconConfigurationDraft, {
    type: 'server-refresh', envelope: saved,
  });
  draft = reconConfigurationDraftReducer(draft, { type: 'edit-packet-interval', value: '1000' });
  draft = reconConfigurationDraftReducer(draft, {
    type: 'edit-json', value: '{"observation_windows_seconds":[10], "draft": ' + 'unfinished',
  });
  return draft;
}

test('packet and JSON edits remain independent across sequential field edits', () => {
  const draft = editDraft();
  assert.equal(draft.metricsPublishIntervalPackets, '1000');
  assert.equal(draft.configurationText, '{"observation_windows_seconds":[10], "draft": unfinished');
  assert.equal(draft.dirty, true);
});

test('background configuration GET keeps the entire unsaved draft intact', () => {
  const draft = editDraft();
  const refreshed = reconConfigurationDraftReducer(draft, { type: 'server-refresh', envelope: saved });
  assert.deepEqual(refreshed, draft);
});

test('viewport and unrelated rerenders do not mutate draft state', () => {
  const draft = editDraft();
  assert.equal(reconConfigurationDraftReducer(draft, { type: 'viewport-resized' }), draft);
  assert.equal(reconConfigurationDraftReducer(draft, { type: 'unrelated-rerender' }), draft);
});

test('failed validation, network failure, and invalid JSON preserve the controlled form state', () => {
  const draft = editDraft();
  for (const failure of ['http-422', 'network-error', 'invalid-json']) {
    assert.equal(reconConfigurationDraftReducer(draft, { type: failure }), draft);
  }
});

test('pristine form hydrates from a saved-configuration GET', () => {
  const draft = reconConfigurationDraftReducer(initialReconConfigurationDraft, {
    type: 'server-refresh', envelope: saved,
  });
  assert.equal(draft.metricsPublishIntervalPackets, '250');
  assert.match(draft.configurationText, /"tcp_port_scan"/);
  assert.equal(draft.dirty, false);
  assert.equal(draft.baseVersion, 3);
});

test('server refresh marks a newer saved version stale without replacing draft text', () => {
  const draft = editDraft();
  const newer = { ...saved, configuration_version: 4, configuration: { ...saved.configuration, metrics_publish_interval_packets: 500 } };
  const refreshed = reconConfigurationDraftReducer(draft, { type: 'server-refresh', envelope: newer });
  assert.equal(refreshed.configurationText, draft.configurationText);
  assert.equal(refreshed.metricsPublishIntervalPackets, '1000');
  assert.equal(refreshed.stale, true);
});

test('confirmed save replaces a draft only with canonical configuration returned by the API', () => {
  const draft = editDraft();
  const confirmed = {
    configuration_valid: true,
    configuration_version: 4,
    configuration: { ...saved.configuration, metrics_publish_interval_packets: 1000 },
  };
  const next = reconConfigurationDraftReducer(draft, { type: 'save-confirmed', envelope: confirmed });
  assert.equal(next.metricsPublishIntervalPackets, '1000');
  assert.equal(next.dirty, false);
  assert.equal(next.baseVersion, 4);
});

test('explicit Reset Draft restores the latest saved values and clears dirty/stale state', () => {
  const draft = editDraft();
  const latest = { ...saved, configuration_version: 4, configuration: { ...saved.configuration, metrics_publish_interval_packets: 500 } };
  const next = reconConfigurationDraftReducer(draft, { type: 'reset-draft', envelope: latest });
  assert.equal(next.metricsPublishIntervalPackets, '500');
  assert.match(next.configurationText, /"metrics_publish_interval_packets": 500/);
  assert.equal(next.dirty, false);
  assert.equal(next.stale, false);
});
