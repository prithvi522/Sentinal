import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DdosConfigurationPayloadError,
  normalizeDdosConfiguration,
  parseMetricsPublishIntervalPackets,
} from '../src/lib/ddosConfiguration.js';

const detectors = {
  volumetric: { enabled: true, minimum_packets: 100, minimum_packets_per_second: 50, minimum_bytes_per_second: 1000, severity: 'HIGH' },
  syn_flood: { enabled: true, minimum_packets: 50, minimum_syn_packets_per_second: 25, minimum_syn_ratio: 0.8, severity: 'HIGH' },
  udp_flood: { enabled: true, minimum_packets: 40, minimum_udp_packets_per_second: 20, minimum_udp_bytes_per_second: 2000, severity: 'MEDIUM' },
  destination_fan_in: { enabled: true, minimum_packets: 40, minimum_unique_sources: 10, minimum_packets_per_second: 20, minimum_bytes_per_second: 2000, severity: 'HIGH' },
  destination_concentration: { enabled: true, minimum_packets: 100, minimum_destination_share: 0.7, severity: 'HIGH' },
  flow_surge: { enabled: true, minimum_packets: 20, minimum_flows_per_second: 4, severity: 'MEDIUM' },
  source_distribution: { enabled: true, minimum_packets: 50, minimum_unique_sources: 10, minimum_entropy_bits: 2.5, maximum_top_source_share: 0.25, severity: 'HIGH' },
  udp_reflection_indicator: { enabled: true, minimum_packets: 20, service_source_ports: [53, 123], minimum_unique_destinations: 5, minimum_bytes_per_second: 1000, severity: 'HIGH' },
  baseline_burst: { enabled: true, minimum_packets: 20, baseline_minimum_samples: 10, minimum_rate_multiplier: 3, severity: 'MEDIUM' },
};

test('normalizes legacy editor names and preserves every nested detector threshold', () => {
  const input = {
    observation_window_seconds: [1, 5, 10, 60],
    cooldown_seconds: 30,
    deduplication_scope: 'source_destination_category',
    metrics_publish_interval_packets: 250,
    detectors,
  };
  const normalized = normalizeDdosConfiguration(input);

  assert.deepEqual(normalized, {
    observation_windows_seconds: [1, 5, 10, 60],
    alert_cooldown_seconds: 30,
    deduplication_scope: 'source_destination_category',
    metrics_publish_interval_packets: 250,
    ...detectors,
  });
  assert.deepEqual(input.detectors, detectors, 'normalization must not mutate the editor state');
});

test('rejects a seconds-based metrics interval instead of guessing a packet count', () => {
  assert.throws(
    () => normalizeDdosConfiguration({ metrics_publishing_interval_seconds: 5 }),
    (error) => error instanceof DdosConfigurationPayloadError
      && error.path === 'metrics_publishing_interval_seconds'
      && error.message.includes('metrics_publish_interval_packets'),
  );
});

test('rejects conflicting legacy and canonical names', () => {
  assert.throws(
    () => normalizeDdosConfiguration({ observation_window_seconds: 1, observation_windows_seconds: [1] }),
    (error) => error instanceof DdosConfigurationPayloadError && error.path === 'observation_window_seconds',
  );
});

test('requires a positive whole packet count within the backend limit', () => {
  assert.equal(parseMetricsPublishIntervalPackets('17'), 17);
  assert.equal(parseMetricsPublishIntervalPackets('1000000'), 1_000_000);
  for (const invalid of ['', '0', '-1', '1.5', '1e2', '1000001', null]) {
    assert.throws(
      () => parseMetricsPublishIntervalPackets(invalid),
      (error) => error instanceof DdosConfigurationPayloadError
        && error.path === 'metrics_publish_interval_packets',
    );
  }
});

test('adds the separately entered packet count to the API payload without a default', () => {
  const normalized = normalizeDdosConfiguration({
    observation_windows_seconds: [1],
    alert_cooldown_seconds: 0,
    deduplication_scope: 'destination_category',
    volumetric: { enabled: true, minimum_packets: 100, minimum_packets_per_second: 50, severity: 'HIGH' },
  }, parseMetricsPublishIntervalPackets('9'));
  assert.equal(normalized.metrics_publish_interval_packets, 9);
});
