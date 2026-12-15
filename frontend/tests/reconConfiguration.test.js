import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  buildReconConfigurationPayload,
  parseReconMetricsPublishIntervalPackets,
  ReconConfigurationPayloadError,
} from '../src/lib/reconConfiguration.js';

const expectedPayload = JSON.parse(readFileSync(
  new URL('../../backend/tests/recon_configuration_expected.json', import.meta.url), 'utf8',
));
const detectorSettings = {
  port_scan: expectedPayload.tcp_port_scan,
  horizontal_scan: expectedPayload.horizontal_scan,
  vertical_scan: expectedPayload.vertical_scan,
  udp_scan: expectedPayload.udp_scan,
  host_discovery: expectedPayload.host_discovery,
};

function legacyEditorPayload() {
  return {
    sliding_windows: [1, 5, 10],
    cooldown_seconds: 30,
    deduplication_scope: 'source_destination_category',
    detectors: structuredClone(detectorSettings),
  };
}

test('maps legacy reconnaissance editor keys to the strict backend schema and retains all rules', () => {
  const input = legacyEditorPayload();
  const { payload, notices } = buildReconConfigurationPayload(input, '250');

  assert.deepEqual(payload, expectedPayload);
  assert.ok(!Object.hasOwn(payload, 'sliding_windows'));
  assert.ok(!Object.hasOwn(payload, 'cooldown_seconds'));
  assert.ok(!Object.hasOwn(payload, 'metrics_interval_seconds'));
  assert.ok(!Object.hasOwn(payload, 'detectors'));
  assert.deepEqual(notices, []);
  assert.equal(input.detectors.port_scan.minimum_unique_destination_ports, 4, 'editor state is not mutated');
  assert.deepEqual(input.detectors.host_discovery.protocols, ['ICMP'], 'protocol normalization does not mutate editor state');
});

test('canonical top-level detector payload is preserved and packet count is numeric', () => {
  const canonical = {
    observation_windows_seconds: [60],
    alert_cooldown_seconds: 0,
    deduplication_scope: 'source_category',
    tcp_port_scan: detectorSettings.port_scan,
  };
  const { payload } = buildReconConfigurationPayload(canonical, '1');
  assert.deepEqual(payload, { ...canonical, metrics_publish_interval_packets: 1 });
  assert.equal(typeof payload.metrics_publish_interval_packets, 'number');
});

test('legacy seconds interval is never converted and explicit packet count wins', () => {
  const { payload } = buildReconConfigurationPayload(legacyEditorPayload(), '750');
  assert.equal(payload.metrics_publish_interval_packets, 750);
  assert.notEqual(payload.metrics_publish_interval_packets, '750');
  assert.throws(
    () => buildReconConfigurationPayload({ ...legacyEditorPayload(), metrics_interval_seconds: 5 }, '750'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'metrics_interval_seconds',
  );
});

test('the separate administrator packet-count input is authoritative over the JSON snapshot', () => {
  const { payload, notices } = buildReconConfigurationPayload(expectedPayload, '1000');
  assert.equal(payload.metrics_publish_interval_packets, 1000);
  assert.ok(notices.some((notice) => /explicit Metrics Publishing Interval.*is used/i.test(notice)));
});

test('conflicting canonical and legacy names are rejected', () => {
  assert.throws(
    () => buildReconConfigurationPayload({ ...legacyEditorPayload(), observation_windows_seconds: [1] }, '10'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'sliding_windows',
  );
  assert.throws(
    () => buildReconConfigurationPayload({
      ...legacyEditorPayload(), tcp_port_scan: detectorSettings.port_scan,
    }, '10'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'detectors.port_scan',
  );
});

test('missing top-level fields are reported by their canonical field name', () => {
  for (const field of ['sliding_windows', 'cooldown_seconds', 'deduplication_scope']) {
    const input = legacyEditorPayload();
    delete input[field];
    assert.throws(
      () => buildReconConfigurationPayload(input, '10'),
      (error) => error instanceof ReconConfigurationPayloadError,
    );
  }
  assert.throws(
    () => buildReconConfigurationPayload(legacyEditorPayload(), ''),
    (error) => error instanceof ReconConfigurationPayloadError
      && error.path === 'metrics_publish_interval_packets',
  );
});

test('rejects unsupported windows, cooldowns, scope, and unknown fields before sending', () => {
  for (const [changes, path] of [
    [{ sliding_windows: [2] }, 'observation_windows_seconds'],
    [{ sliding_windows: [1, 1] }, 'observation_windows_seconds'],
    [{ cooldown_seconds: 1.5 }, 'alert_cooldown_seconds'],
    [{ deduplication_scope: 'global' }, 'deduplication_scope'],
    [{ surprise_field: true }, 'surprise_field'],
  ]) {
    assert.throws(
      () => buildReconConfigurationPayload({ ...legacyEditorPayload(), ...changes }, '10'),
      (error) => error instanceof ReconConfigurationPayloadError && error.path === path,
    );
  }
});

test('unknown detector names are not silently discarded', () => {
  assert.throws(
    () => buildReconConfigurationPayload({
      ...legacyEditorPayload(), detectors: { ...detectorSettings, port_scan: undefined, invented_scan: { enabled: true } },
    }, '10'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'detectors.invented_scan',
  );
});

test('packet interval accepts only an explicit positive integer within the backend limit', () => {
  assert.equal(parseReconMetricsPublishIntervalPackets('17'), 17);
  for (const value of ['', '0', '-1', '1.5', '1e2', '1000001', null]) {
    assert.throws(
      () => parseReconMetricsPublishIntervalPackets(value),
      (error) => error instanceof ReconConfigurationPayloadError
        && error.path === 'metrics_publish_interval_packets',
    );
  }
});

test('accepts the complete nested detector schema used by the backend fixture', () => {
  const { payload } = buildReconConfigurationPayload(expectedPayload, '250');
  assert.deepEqual(payload, expectedPayload);
  assert.deepEqual(Object.keys(payload).filter((key) => detectorSettings[key] || key === 'tcp_port_scan'), [
    'tcp_port_scan', 'horizontal_scan', 'vertical_scan', 'udp_scan', 'host_discovery',
  ]);
});

test('rejects nested fields that are not in the backend detector schemas with exact field paths', () => {
  for (const [detector, field] of [
    ['tcp_port_scan', 'unique_ports_threshold'],
    ['tcp_port_scan', 'min_packets'],
    ['horizontal_scan', 'unique_destinations_threshold'],
    ['vertical_scan', 'min_ports'],
    ['udp_scan', 'entropy_threshold'],
    ['host_discovery', 'protocol'],
  ]) {
    const input = structuredClone(expectedPayload);
    input[detector][field] = 4;
    assert.throws(
      () => buildReconConfigurationPayload(input, '250'),
      (error) => error instanceof ReconConfigurationPayloadError && error.path === `${detector}.${field}`,
    );
  }
});

test('validates all detector threshold types, ranges, and enabled-rule requirements', () => {
  for (const [detector, field, value] of [
    ['tcp_port_scan', 'minimum_unique_destination_ports', 1],
    ['tcp_port_scan', 'minimum_packets', 1.5],
    ['horizontal_scan', 'minimum_dominant_destination_port_share', 1.1],
    ['vertical_scan', 'minimum_port_exploration_rate', 0],
    ['udp_scan', 'minimum_port_entropy_bits', 17],
    ['host_discovery', 'protocols', ['ICMP', 'icmp']],
  ]) {
    const input = structuredClone(expectedPayload);
    input[detector][field] = value;
    assert.throws(
      () => buildReconConfigurationPayload(input, '250'),
      (error) => error instanceof ReconConfigurationPayloadError && error.path === `${detector}.${field}`,
    );
  }

  const missingCommonValue = structuredClone(expectedPayload);
  delete missingCommonValue.tcp_port_scan.minimum_packets;
  assert.throws(
    () => buildReconConfigurationPayload(missingCommonValue, '250'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'tcp_port_scan.minimum_packets',
  );
  const disabledAll = structuredClone(expectedPayload);
  for (const name of ['tcp_port_scan', 'horizontal_scan', 'vertical_scan', 'udp_scan', 'host_discovery']) {
    disabledAll[name].enabled = false;
  }
  assert.throws(
    () => buildReconConfigurationPayload(disabledAll, '250'),
    (error) => error instanceof ReconConfigurationPayloadError && error.path === 'configuration',
  );
});
