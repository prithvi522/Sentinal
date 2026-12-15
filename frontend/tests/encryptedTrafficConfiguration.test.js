import assert from 'node:assert/strict';
import test from 'node:test';
import { buildEncryptedTrafficConfigurationPayload, EncryptedTrafficConfigurationError } from '../src/lib/encryptedTrafficConfiguration.js';
import { encryptedTrafficConfigurationDraftReducer, initialEncryptedTrafficConfigurationDraft } from '../src/lib/encryptedTrafficConfigurationDraft.js';

function validConfiguration() {
  return {
    enabled: true,
    tls_enabled: true,
    quic_enabled: true,
    fingerprint_analysis_enabled: true,
    ja3_enabled: true,
    ja3s_enabled: true,
    ja4_enabled: true,
    behavior_analysis_enabled: false,
    observation_windows_seconds: [10, 60],
    minimum_observation_count: 5,
    maximum_tracked_flows: 1000,
    maximum_retained_observations: 5000,
    maximum_retained_alerts: 500,
    alert_cooldown_seconds: 30,
    deduplication_scope: 'directional_flow_category',
    metrics_publish_interval_packets: 100,
    rare_fingerprint_maximum_occurrences: 2,
    fingerprint_severity: 'MEDIUM',
    metadata_anomaly_analysis_enabled: true,
    tls_metadata_anomaly_minimum_observations: 3,
    tls_metadata_anomaly_severity: 'HIGH',
    minimum_packets_for_behavior: null,
    packet_size_cv_threshold: null,
    interarrival_cv_threshold: null,
    destination_concentration_threshold: null,
    behavior_severity: null,
    quic_metadata_anomaly_minimum_observations: 2,
    quic_severity: 'MEDIUM',
  };
}

test('accepts complete explicit Feature 7 payload without changing administrator values', () => {
  const config = validConfiguration();
  assert.deepEqual(buildEncryptedTrafficConfigurationPayload(config), config);
});

test('rejects unknown fields, wrong numeric types, zero packet interval and invalid observation windows', () => {
  const unexpected = validConfiguration();
  unexpected.detectors = {};
  assert.throws(() => buildEncryptedTrafficConfigurationPayload(unexpected), (error) => error.path === 'detectors');

  for (const value of [0, -1, 1.5, '100', null, 1_000_001]) {
    const config = validConfiguration();
    config.metrics_publish_interval_packets = value;
    assert.throws(() => buildEncryptedTrafficConfigurationPayload(config), (error) => error.path === 'metrics_publish_interval_packets');
  }

  const windows = validConfiguration();
  windows.observation_windows_seconds = [5, 5];
  assert.throws(() => buildEncryptedTrafficConfigurationPayload(windows), (error) => error.path === 'observation_windows_seconds');
});

test('requires configured thresholds for enabled detector families and rejects non-finite values', () => {
  const rarity = validConfiguration();
  delete rarity.rare_fingerprint_maximum_occurrences;
  assert.throws(() => buildEncryptedTrafficConfigurationPayload(rarity), (error) => error.path === 'rare_fingerprint_maximum_occurrences');

  const behavior = validConfiguration();
  behavior.behavior_analysis_enabled = true;
  behavior.packet_size_cv_threshold = Infinity;
  assert.throws(() => buildEncryptedTrafficConfigurationPayload(behavior), (error) => error.path === 'packet_size_cv_threshold');

  const noDetectors = validConfiguration();
  noDetectors.enabled = false;
  noDetectors.tls_enabled = false;
  noDetectors.quic_enabled = false;
  assert.throws(() => buildEncryptedTrafficConfigurationPayload(noDetectors), (error) => error.path === 'fingerprint_analysis_enabled');
});

test('periodic refresh and failed validation preserve unsaved configuration text', () => {
  const saved = { configuration_version: 2, configuration: validConfiguration() };
  const hydrated = encryptedTrafficConfigurationDraftReducer(initialEncryptedTrafficConfigurationDraft, { type: 'server-refresh', envelope: saved });
  const edited = encryptedTrafficConfigurationDraftReducer(hydrated, { type: 'edit', value: '{ incomplete draft' });
  const refreshed = encryptedTrafficConfigurationDraftReducer(edited, { type: 'server-refresh', envelope: { ...saved, configuration_version: 3 } });
  assert.equal(refreshed.text, '{ incomplete draft');
  assert.equal(refreshed.dirty, true);
  assert.equal(refreshed.stale, true);
  assert.equal(encryptedTrafficConfigurationDraftReducer(refreshed, { type: 'http-422' }), refreshed);
});

test('only confirmed save replaces an edited draft', () => {
  const edited = encryptedTrafficConfigurationDraftReducer(initialEncryptedTrafficConfigurationDraft, { type: 'edit', value: '{ unsaved }' });
  const saved = { configuration_version: 4, configuration: validConfiguration() };
  const next = encryptedTrafficConfigurationDraftReducer(edited, { type: 'save-confirmed', envelope: saved });
  assert.equal(next.dirty, false);
  assert.equal(next.baseVersion, 4);
  assert.match(next.text, /"metrics_publish_interval_packets": 100/);
});
