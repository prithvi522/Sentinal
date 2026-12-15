export const EXFILTRATION_CONFIGURATION_FIELDS = Object.freeze([
  'enabled', 'observation_windows_seconds', 'minimum_observation_count', 'minimum_outbound_bytes',
  'minimum_outbound_bytes_per_second', 'outbound_to_inbound_ratio_threshold',
  'destination_concentration_threshold', 'minimum_repeated_large_transfers',
  'burst_minimum_outbound_bytes', 'burst_maximum_duration_seconds', 'minimum_baseline_samples',
  'baseline_deviation_multiplier', 'alert_cooldown_seconds', 'deduplication_scope',
  'metrics_publish_interval_packets', 'maximum_tracked_flows', 'maximum_retained_observations',
  'maximum_retained_alerts', 'maximum_retained_runs', 'volume_severity', 'byte_rate_severity', 'asymmetry_severity',
  'repeated_transfer_severity', 'destination_concentration_severity', 'baseline_deviation_severity',
  'burst_severity',
]);

export class ExfiltrationConfigurationError extends Error {
  constructor(field, message) {
    super(message);
    this.name = 'ExfiltrationConfigurationError';
    this.field = field;
  }
}

/** Validate exact wire names/types locally; backend Pydantic validation remains authoritative. */
export function buildExfiltrationConfigurationPayload(text) {
  let payload;
  try { payload = JSON.parse(text); }
  catch (error) { throw new ExfiltrationConfigurationError('configuration', `Configuration JSON is invalid: ${error.message}`); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ExfiltrationConfigurationError('configuration', 'Configuration must be one JSON object.');
  }
  for (const field of EXFILTRATION_CONFIGURATION_FIELDS) {
    if (!Object.hasOwn(payload, field)) throw new ExfiltrationConfigurationError(field, `${field} is required.`);
  }
  const allowed = new Set(EXFILTRATION_CONFIGURATION_FIELDS);
  const forbidden = Object.keys(payload).find((field) => !allowed.has(field));
  if (forbidden) throw new ExfiltrationConfigurationError(forbidden, `${forbidden} is not a supported Feature 8 field.`);
  if (typeof payload.enabled !== 'boolean') throw new ExfiltrationConfigurationError('enabled', 'enabled must be a boolean.');
  if (payload.deduplication_scope !== 'source_destination_category') {
    throw new ExfiltrationConfigurationError('deduplication_scope', 'Use source_destination_category.');
  }
  if (!Array.isArray(payload.observation_windows_seconds) || payload.observation_windows_seconds.length < 1) {
    throw new ExfiltrationConfigurationError('observation_windows_seconds', 'Enter at least one observation window in seconds.');
  }
  const integerFields = [
    'minimum_observation_count', 'minimum_outbound_bytes', 'minimum_repeated_large_transfers',
    'burst_minimum_outbound_bytes', 'burst_maximum_duration_seconds', 'minimum_baseline_samples',
    'alert_cooldown_seconds', 'metrics_publish_interval_packets', 'maximum_tracked_flows',
    'maximum_retained_observations', 'maximum_retained_alerts',
    'maximum_retained_runs',
  ];
  for (const [index, value] of payload.observation_windows_seconds.entries()) {
    if (!Number.isInteger(value) || value <= 0) throw new ExfiltrationConfigurationError(`observation_windows_seconds.${index}`, 'Window must be a positive whole number of seconds.');
  }
  for (const field of integerFields) {
    if (!Number.isInteger(payload[field])) throw new ExfiltrationConfigurationError(field, `${field} must be a whole number.`);
  }
  for (const field of ['minimum_outbound_bytes_per_second', 'outbound_to_inbound_ratio_threshold', 'destination_concentration_threshold', 'baseline_deviation_multiplier']) {
    if (typeof payload[field] !== 'number' || !Number.isFinite(payload[field])) {
      throw new ExfiltrationConfigurationError(field, `${field} must be a finite number.`);
    }
  }
  const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  for (const field of ['volume_severity', 'byte_rate_severity', 'asymmetry_severity', 'repeated_transfer_severity',
    'destination_concentration_severity', 'baseline_deviation_severity', 'burst_severity']) {
    if (!severities.includes(payload[field])) throw new ExfiltrationConfigurationError(field, `${field} must be LOW, MEDIUM, HIGH, or CRITICAL.`);
  }
  return payload;
}
