const required = [
  'enabled', 'tls_enabled', 'quic_enabled', 'fingerprint_analysis_enabled', 'ja3_enabled', 'ja3s_enabled',
  'ja4_enabled', 'behavior_analysis_enabled', 'observation_windows_seconds', 'minimum_observation_count',
  'maximum_tracked_flows', 'maximum_retained_observations', 'maximum_retained_alerts',
  'alert_cooldown_seconds', 'deduplication_scope', 'metrics_publish_interval_packets',
  'metadata_anomaly_analysis_enabled',
];
const allowed = new Set([
  ...required, 'rare_fingerprint_maximum_occurrences', 'fingerprint_severity',
  'tls_metadata_anomaly_minimum_observations', 'tls_metadata_anomaly_severity',
  'minimum_packets_for_behavior', 'packet_size_cv_threshold', 'interarrival_cv_threshold',
  'destination_concentration_threshold', 'behavior_severity',
  'quic_metadata_anomaly_minimum_observations', 'quic_severity',
]);
const integerRanges = {
  minimum_observation_count: [2, 1_000_000], maximum_tracked_flows: [100, 250_000],
  maximum_retained_observations: [100, 250_000], maximum_retained_alerts: [1, 100_000],
  alert_cooldown_seconds: [0, 86_400], metrics_publish_interval_packets: [1, 1_000_000],
  rare_fingerprint_maximum_occurrences: [1, 1_000_000],
  tls_metadata_anomaly_minimum_observations: [1, 1_000_000],
  minimum_packets_for_behavior: [2, 1_000_000],
  quic_metadata_anomaly_minimum_observations: [1, 1_000_000],
};
const numericRanges = {
  packet_size_cv_threshold: [0, 100_000], interarrival_cv_threshold: [0, 100_000],
  destination_concentration_threshold: [0, 1],
};
const severities = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

export class EncryptedTrafficConfigurationError extends Error {
  constructor(path, message) {
    super(message);
    this.name = 'EncryptedTrafficConfigurationError';
    this.path = path;
  }
}

function fail(path, message) {
  throw new EncryptedTrafficConfigurationError(path, message);
}

function requireSeverity(payload, field) {
  if (!severities.has(payload[field])) fail(field, 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
}

/** Validate the form draft against the public Pydantic schema without adding values. */
export function buildEncryptedTrafficConfigurationPayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    fail('configuration', 'Configuration must be a JSON object.');
  }
  for (const key of Object.keys(input)) {
    if (!allowed.has(key)) fail(key, `${key} is not declared by the Feature 7 configuration schema.`);
  }
  for (const field of required) {
    if (!Object.hasOwn(input, field) || input[field] === null || input[field] === '') {
      fail(field, `${field} is required.`);
    }
  }
  for (const field of [
    'enabled', 'tls_enabled', 'quic_enabled', 'fingerprint_analysis_enabled', 'ja3_enabled',
    'ja3s_enabled', 'ja4_enabled', 'behavior_analysis_enabled', 'metadata_anomaly_analysis_enabled',
  ]) {
    if (typeof input[field] !== 'boolean') fail(field, `${field} must be true or false.`);
  }
  if (input.enabled !== (input.tls_enabled || input.quic_enabled || input.behavior_analysis_enabled)) {
    fail('enabled', 'enabled must be true exactly when TLS, QUIC, or behavior analysis is enabled.');
  }
  if (input.fingerprint_analysis_enabled && !input.tls_enabled) {
    fail('fingerprint_analysis_enabled', 'Fingerprint analysis requires tls_enabled=true.');
  }
  if ((input.ja3_enabled || input.ja3s_enabled || input.ja4_enabled) && !input.fingerprint_analysis_enabled) {
    fail('fingerprint_analysis_enabled', 'JA3/JA3S/JA4 calculation requires fingerprint_analysis_enabled=true.');
  }
  if (!Array.isArray(input.observation_windows_seconds) || !input.observation_windows_seconds.length
    || input.observation_windows_seconds.length > 16
    || input.observation_windows_seconds.some((value) => !Number.isInteger(value) || value < 1 || value > 86_400)
    || new Set(input.observation_windows_seconds).size !== input.observation_windows_seconds.length) {
    fail('observation_windows_seconds', 'Enter 1 to 16 unique whole-second windows from 1 to 86400.');
  }
  if (input.deduplication_scope !== 'directional_flow_category') {
    fail('deduplication_scope', 'deduplication_scope must be directional_flow_category.');
  }
  for (const [field, [minimum, maximum]] of Object.entries(integerRanges)) {
    if (!Object.hasOwn(input, field)) {
      if (input[field] === null) continue;
      if (['rare_fingerprint_maximum_occurrences', 'tls_metadata_anomaly_minimum_observations',
        'minimum_packets_for_behavior', 'quic_metadata_anomaly_minimum_observations'].includes(field)) continue;
      fail(field, `${field} is required.`);
    }
    if (input[field] === null) continue;
    if (!Number.isInteger(input[field]) || input[field] < minimum || input[field] > maximum) {
      fail(field, `Enter a whole number from ${minimum} to ${maximum}.`);
    }
  }
  for (const [field, [minimum, maximum]] of Object.entries(numericRanges)) {
    if (input[field] === undefined || input[field] === null) continue;
    if (typeof input[field] !== 'number' || !Number.isFinite(input[field]) || input[field] < minimum || input[field] > maximum) {
      fail(field, `Enter a finite number from ${minimum} to ${maximum}.`);
    }
  }
  for (const field of ['fingerprint_severity', 'tls_metadata_anomaly_severity', 'behavior_severity', 'quic_severity']) {
    if (input[field] !== undefined && input[field] !== null && !severities.has(input[field])) {
      fail(field, 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
    }
  }
  if (input.fingerprint_analysis_enabled) {
    if (!Number.isInteger(input.rare_fingerprint_maximum_occurrences)) {
      fail('rare_fingerprint_maximum_occurrences', 'An explicit positive whole-number rarity limit is required.');
    }
    requireSeverity(input, 'fingerprint_severity');
  }
  if (input.metadata_anomaly_analysis_enabled) {
    if (!input.tls_enabled) fail('metadata_anomaly_analysis_enabled', 'TLS metadata anomaly analysis requires TLS to be enabled.');
    if (!Number.isInteger(input.tls_metadata_anomaly_minimum_observations)) {
      fail('tls_metadata_anomaly_minimum_observations', 'An explicit positive observation count is required.');
    }
    requireSeverity(input, 'tls_metadata_anomaly_severity');
  }
  if (input.behavior_analysis_enabled) {
    for (const field of ['minimum_packets_for_behavior', 'packet_size_cv_threshold',
      'interarrival_cv_threshold', 'destination_concentration_threshold']) {
      if (input[field] === undefined || input[field] === null) fail(field, `${field} is required for behavior analysis.`);
    }
    requireSeverity(input, 'behavior_severity');
  }
  if (input.quic_enabled) {
    if (!Number.isInteger(input.quic_metadata_anomaly_minimum_observations)) {
      fail('quic_metadata_anomaly_minimum_observations', 'An explicit positive observation count is required.');
    }
    requireSeverity(input, 'quic_severity');
  }
  return { ...input, observation_windows_seconds: [...input.observation_windows_seconds] };
}
