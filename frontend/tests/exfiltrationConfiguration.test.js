import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildExfiltrationConfigurationRequestBody,
  buildExfiltrationConfigurationPayload,
  EXFILTRATION_CONFIGURATION_FIELDS,
  ExfiltrationConfigurationError,
  parseExfiltrationConfigurationResponse,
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

test('Feature 8 editor rejects schema-invalid windows and threshold ranges locally', () => {
  for (const invalid of [
    { observation_windows_seconds: [30, 30] },
    { observation_windows_seconds: [86_401] },
    { minimum_outbound_bytes_per_second: 0 },
    { outbound_to_inbound_ratio_threshold: 0.5 },
    { destination_concentration_threshold: 0 },
    { baseline_deviation_multiplier: 0 },
    { maximum_retained_runs: 0 },
  ]) {
    const candidate = { ...validConfiguration, ...invalid };
    assert.throws(() => buildExfiltrationConfigurationPayload(JSON.stringify(candidate)), ExfiltrationConfigurationError);
  }
});

test('Feature 8 preserves exact signed-64-bit byte thresholds through request and saved-config refresh', () => {
  const text = JSON.stringify(validConfiguration)
    .replace('"minimum_outbound_bytes":100000', '"minimum_outbound_bytes":9223372036854775807')
    .replace('"burst_minimum_outbound_bytes":200000', '"burst_minimum_outbound_bytes":9223372036854775807');
  assert.doesNotThrow(() => buildExfiltrationConfigurationPayload(text));
  assert.equal(buildExfiltrationConfigurationRequestBody(text), text);

  const responseText = `{"configuration_version":9,"configuration":${text}}`;
  const refreshed = parseExfiltrationConfigurationResponse(responseText);
  assert.match(refreshed.configurationText, /"minimum_outbound_bytes":9223372036854775807/);
  assert.match(refreshed.configurationText, /"burst_minimum_outbound_bytes":9223372036854775807/);
});

test('Feature 8 rejects out-of-range, decimal, or negative exact byte tokens', () => {
  for (const invalid of ['9223372036854775808', '1.0', '-1']) {
    const text = JSON.stringify(validConfiguration)
      .replace('"minimum_outbound_bytes":100000', `"minimum_outbound_bytes":${invalid}`);
    assert.throws(() => buildExfiltrationConfigurationPayload(text),
      (error) => error instanceof ExfiltrationConfigurationError && error.field === 'minimum_outbound_bytes');
  }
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
