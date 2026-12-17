import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDnsConfigurationPayload, DnsConfigurationPayloadError } from '../src/lib/dnsConfiguration.js';
import { dnsConfigurationDraftReducer, initialDnsConfigurationDraft } from '../src/lib/dnsConfigurationDraft.js';

function validConfig() {
  return {
    enabled: true,
    dga_enabled: true,
    tunnelling_enabled: true,
    query_anomaly_enabled: false,
    observation_windows_seconds: [10, 60],
    minimum_dns_queries: 4,
    ngram_sizes: [2, 3],
    dga_entropy_threshold: 3.6,
    dga_digit_ratio_threshold: 0.2,
    dga_maximum_vowel_ratio: 0.25,
    dga_rare_ngram_ratio_threshold: 0.5,
    dga_minimum_label_length: 12,
    dga_minimum_indicators: 2,
    dga_minimum_severity: 'MEDIUM',
    tunnelling_maximum_label_length: 32,
    tunnelling_maximum_query_length: 80,
    tunnelling_minimum_unique_subdomains: 8,
    tunnelling_minimum_queries_per_second: 2.5,
    tunnelling_label_entropy_threshold: 3.2,
    tunnelling_txt_query_proportion_threshold: 0.4,
    tunnelling_minimum_indicators: 2,
    tunnelling_minimum_severity: 'HIGH',
    query_anomaly_minimum_malformed_packets: null,
    query_anomaly_minimum_invalid_query_names: null,
    query_anomaly_minimum_empty_questions: null,
    query_anomaly_minimum_severity: null,
    alert_cooldown_seconds: 30,
    deduplication_scope: 'source_domain_category',
    metrics_publish_interval_packets: 250,
    maximum_retained_observations: 10000,
    maximum_retained_alerts: 1000,
  };
}

test('builds a complete explicit DNS configuration without changing administrator values', () => {
  const input = validConfig();
  const payload = buildDnsConfigurationPayload(input);
  assert.deepEqual(payload, input);
});

test('requires explicit thresholds for enabled detectors and rejects incorrect types/ranges', () => {
  const missing = validConfig();
  delete missing.dga_entropy_threshold;
  assert.throws(() => buildDnsConfigurationPayload(missing), (error) => error instanceof DnsConfigurationPayloadError && error.path === 'dga_entropy_threshold');

  for (const value of [0, -1, 1.2, '2', null]) {
    const input = validConfig();
    input.metrics_publish_interval_packets = value;
    assert.throws(() => buildDnsConfigurationPayload(input), DnsConfigurationPayloadError);
  }

  const forbidden = validConfig();
  forbidden.threshold = 12;
  assert.throws(() => buildDnsConfigurationPayload(forbidden), (error) => error.path === 'threshold');

  const windows = validConfig();
  windows.observation_windows_seconds = [10, 10];
  assert.throws(() => buildDnsConfigurationPayload(windows), (error) => error.path === 'observation_windows_seconds');
});

test('permits an explicitly disabled configuration with no operational detector thresholds', () => {
  const config = validConfig();
  config.enabled = false;
  config.dga_enabled = false;
  config.tunnelling_enabled = false;
  config.query_anomaly_enabled = false;
  for (const field of [
    'dga_entropy_threshold', 'dga_digit_ratio_threshold', 'dga_maximum_vowel_ratio',
    'dga_rare_ngram_ratio_threshold', 'dga_minimum_label_length', 'dga_minimum_indicators',
    'tunnelling_maximum_label_length', 'tunnelling_maximum_query_length',
    'tunnelling_minimum_unique_subdomains', 'tunnelling_minimum_queries_per_second',
    'tunnelling_label_entropy_threshold', 'tunnelling_txt_query_proportion_threshold', 'tunnelling_minimum_indicators',
  ]) delete config[field];
  assert.equal(buildDnsConfigurationPayload(config).enabled, false);
});

test('matches the backend optional query anomaly switch default without injecting it', () => {
  const config = validConfig();
  delete config.query_anomaly_enabled;
  const payload = buildDnsConfigurationPayload(config);
  assert.equal(Object.hasOwn(payload, 'query_anomaly_enabled'), false);
});

test('query anomaly alerts require administrator-selected limits and severity', () => {
  const config = validConfig();
  config.dga_enabled = false;
  config.tunnelling_enabled = false;
  config.query_anomaly_enabled = true;
  config.enabled = true;
  config.query_anomaly_minimum_malformed_packets = 3;
  config.query_anomaly_minimum_invalid_query_names = 2;
  config.query_anomaly_minimum_empty_questions = null;
  config.query_anomaly_minimum_severity = 'HIGH';
  assert.equal(buildDnsConfigurationPayload(config).query_anomaly_minimum_malformed_packets, 3);

  config.query_anomaly_minimum_malformed_packets = null;
  config.query_anomaly_minimum_invalid_query_names = null;
  assert.throws(() => buildDnsConfigurationPayload(config), (error) => error.path === 'query_anomaly_minimum_malformed_packets');
});

test('background refresh and validation failures preserve an edited draft', () => {
  const saved = { configuration_version: 2, configuration: validConfig() };
  const initial = dnsConfigurationDraftReducer(initialDnsConfigurationDraft, { type: 'server-refresh', envelope: saved });
  const edited = dnsConfigurationDraftReducer(initial, { type: 'edit', value: '{ "unsaved": true }' });
  const refreshed = dnsConfigurationDraftReducer(edited, { type: 'server-refresh', envelope: { ...saved, configuration_version: 3 } });
  assert.equal(refreshed.text, '{ "unsaved": true }');
  assert.equal(refreshed.stale, true);
  assert.equal(dnsConfigurationDraftReducer(refreshed, { type: 'edit', value: refreshed.text }).text, refreshed.text);
  assert.equal(dnsConfigurationDraftReducer(refreshed, { type: 'save-confirmed', envelope: saved }).dirty, false);
});
