import assert from 'node:assert/strict';
import test from 'node:test';
import { buildBotnetConfigurationPayload, BotnetConfigurationPayloadError } from '../src/lib/botnetConfiguration.js';
import { botnetConfigurationDraftReducer, initialBotnetConfigurationDraft } from '../src/lib/botnetConfigurationDraft.js';

const validConfiguration = () => ({
  enabled: true,
  observation_windows_seconds: [30, 60],
  minimum_observation_count: 3,
  minimum_communication_events: 3,
  maximum_coefficient_of_variation: 0.2,
  maximum_median_absolute_deviation_ratio: 0.2,
  maximum_timing_jitter_seconds: 1,
  minimum_periodicity_score: 0.8,
  minimum_repeated_destination_count: 3,
  minimum_destination_concentration: 0.75,
  alert_cooldown_seconds: 20,
  deduplication_scope: 'source_destination_service',
  metrics_publish_interval_packets: 100,
  maximum_tracked_sources: 10,
  maximum_communication_keys: 100,
  maximum_observations_per_key: 100,
  maximum_retained_alerts: 100,
  severity: 'HIGH',
});

test('accepts a complete explicit configuration without injecting operational values', () => {
  const value = validConfiguration();
  assert.deepEqual(buildBotnetConfigurationPayload(value), value);
});

test('reports missing and unknown configuration fields', () => {
  const missing = validConfiguration();
  delete missing.metrics_publish_interval_packets;
  assert.throws(() => buildBotnetConfigurationPayload(missing), (error) => {
    assert.ok(error instanceof BotnetConfigurationPayloadError);
    assert.equal(error.path, 'metrics_publish_interval_packets');
    return true;
  });
  assert.throws(() => buildBotnetConfigurationPayload({ ...validConfiguration(), threshold: 4 }), /not declared/);
});

test('rejects non-integer windows, retention underflow, and excessive bounded state', () => {
  assert.throws(() => buildBotnetConfigurationPayload({ ...validConfiguration(), observation_windows_seconds: [30.5] }), /unique whole-second windows/);
  assert.throws(() => buildBotnetConfigurationPayload({ ...validConfiguration(), maximum_observations_per_key: 2 }), /whole number/);
  assert.throws(() => buildBotnetConfigurationPayload({
    ...validConfiguration(), maximum_communication_keys: 100_000, maximum_observations_per_key: 100,
  }), /bounded 250000/);
});

test('background polling and failed validation preserve the administrator draft', () => {
  const saved = { configuration_version: 1, configuration: validConfiguration() };
  let state = botnetConfigurationDraftReducer(initialBotnetConfigurationDraft, { type: 'server-refresh', envelope: saved });
  state = botnetConfigurationDraftReducer(state, { type: 'edit', value: '{"enabled":false' });
  const draftText = state.text;
  state = botnetConfigurationDraftReducer(state, {
    type: 'server-refresh', envelope: { configuration_version: 2, configuration: { ...validConfiguration(), enabled: false } },
  });
  assert.equal(state.text, draftText);
  assert.equal(state.dirty, true);
  assert.equal(state.stale, true);
  const savedAgain = botnetConfigurationDraftReducer(state, { type: 'save-confirmed', envelope: saved });
  assert.equal(savedAgain.text, JSON.stringify(saved.configuration, null, 2));
  assert.equal(savedAgain.dirty, false);
});
