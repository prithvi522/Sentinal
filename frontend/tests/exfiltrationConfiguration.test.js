import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildExfiltrationConfigurationPayload,
  EXFILTRATION_CONFIGURATION_FIELDS,
  ExfiltrationConfigurationError,
} from '../src/lib/exfiltrationConfiguration.js';
import {
  exfiltrationConfigurationDraftReducer,
  initialExfiltrationConfigurationDraft,
} from '../src/lib/exfiltrationConfigurationDraft.js';

const validConfiguration = Object.freeze({
  enabled: true,
  observation_windows_seconds: [30, 300],
  minimum_observation_count: 2,
  minimum_outbound_bytes: 100000,
  minimum_outbound_bytes_per_second: 50000,
  outbound_to_inbound_ratio_threshold: 4,
  destination_concentration_threshold: 0.8,
  minimum_repeated_large_transfers: 2,
  burst_minimum_outbound_bytes: 200000,
  burst_maximum_duration_seconds: 30,
  minimum_baseline_samples: 3,
  baseline_deviation_multiplier: 3,
  alert_cooldown_seconds: 60,
  deduplication_scope: 'source_destination_category',
  metrics_publish_interval_packets: 100,
  maximum_tracked_flows: 1000,
  maximum_retained_observations: 1000,
  maximum_retained_alerts: 100,
  maximum_retained_runs: 100,
  volume_severity: 'MEDIUM',
  byte_rate_severity: 'MEDIUM',
  asymmetry_severity: 'HIGH',
  repeated_transfer_severity: 'HIGH',
  destination_concentration_severity: 'MEDIUM',
  baseline_deviation_severity: 'HIGH',
  burst_severity: 'HIGH',
});

test('Feature 8 payload keeps the exact required wire schema', () => {
  const parsed = buildExfiltrationConfigurationPayload(JSON.stringify(validConfiguration));
  assert.deepEqual(Object.keys(parsed).sort(), [...EXFILTRATION_CONFIGURATION_FIELDS].sort());
  assert.deepEqual(parsed, validConfiguration);
  assert.equal(parsed.metrics_publish_interval_packets, 100);
});

test('Feature 8 payload rejects missing, unknown, and mistyped values without defaults', () => {
  const missing = { ...validConfiguration };
  delete missing.minimum_outbound_bytes;
  assert.throws(() => buildExfiltrationConfigurationPayload(JSON.stringify(missing)),
    (error) => error instanceof ExfiltrationConfigurationError && error.field === 'minimum_outbound_bytes');

  const forbidden = { ...validConfiguration, metrics_publishing_interval_seconds: 5 };
  assert.throws(() => buildExfiltrationConfigurationPayload(JSON.stringify(forbidden)),
    (error) => error instanceof ExfiltrationConfigurationError && error.field === 'metrics_publishing_interval_seconds');

  const invalidWindow = { ...validConfiguration, observation_windows_seconds: ['30'] };
  assert.throws(() => buildExfiltrationConfigurationPayload(JSON.stringify(invalidWindow)),
    (error) => error instanceof ExfiltrationConfigurationError && error.field === 'observation_windows_seconds.0');
});

test('polling and failed saves preserve the administrator draft', () => {
  const saved = { configuration_version: 4, configuration: validConfiguration };
  const initial = exfiltrationConfigurationDraftReducer(initialExfiltrationConfigurationDraft,
    { type: 'server-refresh', envelope: saved });
  const edited = exfiltrationConfigurationDraftReducer(initial,
    { type: 'edit', value: '{\"minimum_outbound_bytes\": 123}' });
  const refreshed = exfiltrationConfigurationDraftReducer(edited,
    { type: 'server-refresh', envelope: { configuration_version: 5, configuration: validConfiguration } });
  assert.equal(refreshed.text, edited.text);
  assert.equal(refreshed.dirty, true);
  assert.equal(refreshed.stale, true);

  const confirmed = exfiltrationConfigurationDraftReducer(refreshed,
    { type: 'save-confirmed', envelope: saved });
  assert.equal(confirmed.text, JSON.stringify(validConfiguration, null, 2));
  assert.equal(confirmed.dirty, false);
});
