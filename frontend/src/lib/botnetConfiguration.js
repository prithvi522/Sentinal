export class BotnetConfigurationPayloadError extends Error {
  constructor(path, message) {
    super(message);
    this.name = 'BotnetConfigurationPayloadError';
    this.path = path;
  }
}

const required = [
  'enabled', 'observation_windows_seconds', 'minimum_observation_count',
  'minimum_communication_events', 'maximum_coefficient_of_variation',
  'maximum_median_absolute_deviation_ratio', 'maximum_timing_jitter_seconds',
  'minimum_periodicity_score', 'minimum_repeated_destination_count',
  'minimum_destination_concentration', 'alert_cooldown_seconds', 'deduplication_scope',
  'metrics_publish_interval_packets', 'maximum_tracked_sources',
  'maximum_communication_keys', 'maximum_observations_per_key', 'maximum_retained_alerts', 'severity',
];
const integerRanges = {
  minimum_observation_count: [3, 100_000],
  minimum_communication_events: [3, 100_000],
  minimum_repeated_destination_count: [2, 100_000],
  alert_cooldown_seconds: [0, 86_400],
  metrics_publish_interval_packets: [1, 1_000_000],
  maximum_tracked_sources: [1, 100_000],
  maximum_communication_keys: [1, 1_000_000],
  maximum_observations_per_key: [3, 100_000],
  maximum_retained_alerts: [1, 100_000],
};
const numberRanges = {
  maximum_coefficient_of_variation: [0, 2],
  maximum_median_absolute_deviation_ratio: [0, 2],
  maximum_timing_jitter_seconds: [0, 86_400],
  minimum_periodicity_score: [0, 1],
  minimum_destination_concentration: [0, 1],
};
const validSeverities = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const validScopes = new Set(['source_destination', 'source_destination_service']);

export function buildBotnetConfigurationPayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new BotnetConfigurationPayloadError('configuration', 'Configuration must be a JSON object.');
  }
  const payload = { ...input };
  const allowed = new Set(required);
  const unexpected = Object.keys(payload).find((key) => !allowed.has(key));
  if (unexpected) throw new BotnetConfigurationPayloadError(unexpected, `${unexpected} is not declared by the Feature 5 backend schema.`);
  for (const field of required) {
    if (!Object.hasOwn(payload, field) || payload[field] === null || payload[field] === '') {
      throw new BotnetConfigurationPayloadError(field, `${field} is required.`);
    }
  }
  if (typeof payload.enabled !== 'boolean') {
    throw new BotnetConfigurationPayloadError('enabled', 'enabled must be true or false.');
  }
  if (!Array.isArray(payload.observation_windows_seconds) || !payload.observation_windows_seconds.length
    || payload.observation_windows_seconds.length > 16
    || payload.observation_windows_seconds.some((value) => !Number.isInteger(value) || value < 1 || value > 86_400)
    || new Set(payload.observation_windows_seconds).size !== payload.observation_windows_seconds.length) {
    throw new BotnetConfigurationPayloadError('observation_windows_seconds', 'Enter 1 to 16 unique whole-second windows from 1 to 86400.');
  }
  for (const [field, [minimum, maximum]] of Object.entries(integerRanges)) {
    if (!Number.isInteger(payload[field]) || payload[field] < minimum || payload[field] > maximum) {
      throw new BotnetConfigurationPayloadError(field, `Enter a whole number from ${minimum} to ${maximum}.`);
    }
  }
  for (const [field, [minimum, maximum]] of Object.entries(numberRanges)) {
    const value = payload[field];
    if (typeof value !== 'number' || !Number.isFinite(value) || value < minimum || value > maximum) {
      throw new BotnetConfigurationPayloadError(field, `Enter a number from ${minimum} to ${maximum}.`);
    }
  }
  if (payload.maximum_observations_per_key < Math.max(payload.minimum_observation_count, payload.minimum_communication_events)) {
    throw new BotnetConfigurationPayloadError('maximum_observations_per_key', 'Retention must cover the configured minimum observation and communication-event counts.');
  }
  if (payload.maximum_communication_keys * payload.maximum_observations_per_key > 250_000) {
    throw new BotnetConfigurationPayloadError('maximum_communication_keys', 'Configured key retention exceeds the bounded 250000 event-reference safety limit.');
  }
  if (payload.maximum_tracked_sources * payload.maximum_observations_per_key * payload.observation_windows_seconds.length > 250_000) {
    throw new BotnetConfigurationPayloadError('maximum_tracked_sources', 'Configured source and window retention exceeds the bounded 250000 event-reference safety limit.');
  }
  if (!validScopes.has(payload.deduplication_scope)) {
    throw new BotnetConfigurationPayloadError('deduplication_scope', 'Choose source_destination or source_destination_service.');
  }
  if (!validSeverities.has(payload.severity)) {
    throw new BotnetConfigurationPayloadError('severity', 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
  }
  return payload;
}

export const botnetConfigurationFields = required;
