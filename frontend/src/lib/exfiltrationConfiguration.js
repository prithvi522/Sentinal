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

const integerRanges = {
  minimum_observation_count: [2, 1_000_000],
  minimum_repeated_large_transfers: [2, 100_000],
  burst_maximum_duration_seconds: [1, 86_400],
  minimum_baseline_samples: [3, 100_000],
  alert_cooldown_seconds: [0, 86_400],
  metrics_publish_interval_packets: [1, 1_000_000],
  maximum_tracked_flows: [100, 250_000],
  maximum_retained_observations: [100, 250_000],
  maximum_retained_alerts: [1, 100_000],
  maximum_retained_runs: [1, 100_000],
};
const numberRanges = {
  minimum_outbound_bytes_per_second: [0, 1e15],
  outbound_to_inbound_ratio_threshold: [1, 1e12],
  destination_concentration_threshold: [0, 1],
  baseline_deviation_multiplier: [0, 1_000_000],
};

function skipWhitespace(text, index) {
  while (/\s/.test(text[index] || '')) index += 1;
  return index;
}

function scanStringEnd(text, start) {
  for (let index = start + 1; index < text.length; index += 1) {
    if (text[index] === '\\') index += 1;
    else if (text[index] === '"') return index + 1;
  }
  throw new Error('Invalid JSON string.');
}

function scanValueEnd(text, start) {
  const first = text[start];
  if (first === '"') return scanStringEnd(text, start);
  if (first === '{' || first === '[') {
    const stack = [first === '{' ? '}' : ']'];
    for (let index = start + 1; index < text.length; index += 1) {
      const char = text[index];
      if (char === '"') index = scanStringEnd(text, index) - 1;
      else if (char === '{') stack.push('}');
      else if (char === '[') stack.push(']');
      else if (char === '}' || char === ']') {
        if (stack.pop() !== char) throw new Error('Invalid JSON structure.');
        if (!stack.length) return index + 1;
      }
    }
    throw new Error('Invalid JSON structure.');
  }
  let index = start;
  while (index < text.length && ![',', '}', ']'].includes(text[index])) index += 1;
  return index;
}

function topLevelRawFields(text) {
  const fields = new Map();
  let index = skipWhitespace(text, 0);
  if (text[index] !== '{') return fields;
  index = skipWhitespace(text, index + 1);
  while (index < text.length && text[index] !== '}') {
    if (text[index] !== '"') throw new Error('Invalid JSON object key.');
    const keyEnd = scanStringEnd(text, index);
    const key = JSON.parse(text.slice(index, keyEnd));
    index = skipWhitespace(text, keyEnd);
    if (text[index] !== ':') throw new Error('Invalid JSON object field.');
    const valueStart = skipWhitespace(text, index + 1);
    const valueEnd = scanValueEnd(text, valueStart);
    if (fields.has(key)) throw new Error(`Duplicate JSON field: ${key}.`);
    fields.set(key, text.slice(valueStart, valueEnd).trim());
    index = skipWhitespace(text, valueEnd);
    if (text[index] === ',') index = skipWhitespace(text, index + 1);
    else if (text[index] !== '}') throw new Error('Invalid JSON object delimiter.');
  }
  return fields;
}

function validateInt64Token(raw, field) {
  if (!/^(?:0|[1-9]\d*)$/.test(raw || '')) {
    throw new ExfiltrationConfigurationError(field, `${field} must be an exact positive JSON integer.`);
  }
  const value = BigInt(raw);
  if (value < 1n || value > (2n ** 63n) - 1n) {
    throw new ExfiltrationConfigurationError(field, `${field} must be from 1 to 9223372036854775807.`);
  }
}

export function buildExfiltrationConfigurationRequestBody(text) {
  buildExfiltrationConfigurationPayload(text);
  return text;
}

export function parseExfiltrationConfigurationResponse(text) {
  const envelope = JSON.parse(text);
  const rawConfiguration = topLevelRawFields(text).get('configuration');
  return {
    envelope,
    configurationText: envelope?.configuration && rawConfiguration && rawConfiguration !== 'null'
      ? rawConfiguration : '',
  };
}

/** Validate exact wire names/types locally; backend Pydantic validation remains authoritative. */
export function buildExfiltrationConfigurationPayload(text) {
  let payload;
  try { payload = JSON.parse(text); }
  catch (error) { throw new ExfiltrationConfigurationError('configuration', `Configuration JSON is invalid: ${error.message}`); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ExfiltrationConfigurationError('configuration', 'Configuration must be one JSON object.');
  }
  let rawFields;
  try { rawFields = topLevelRawFields(text); }
  catch (error) { throw new ExfiltrationConfigurationError('configuration', error.message); }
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
  if (!Array.isArray(payload.observation_windows_seconds) || payload.observation_windows_seconds.length < 1
    || payload.observation_windows_seconds.length > 16
    || new Set(payload.observation_windows_seconds).size !== payload.observation_windows_seconds.length) {
    throw new ExfiltrationConfigurationError('observation_windows_seconds', 'Enter 1 to 16 unique observation windows in whole seconds.');
  }
  for (const [index, value] of payload.observation_windows_seconds.entries()) {
    if (!Number.isInteger(value) || value < 1 || value > 86_400) throw new ExfiltrationConfigurationError(`observation_windows_seconds.${index}`, 'Window must be a whole number from 1 to 86400 seconds.');
  }
  for (const [field, [minimum, maximum]] of Object.entries(integerRanges)) {
    if (!Number.isSafeInteger(payload[field]) || payload[field] < minimum || payload[field] > maximum) {
      throw new ExfiltrationConfigurationError(field, `Enter a whole number from ${minimum} to ${maximum}. This browser JSON editor requires an exactly representable integer.`);
    }
  }
  validateInt64Token(rawFields.get('minimum_outbound_bytes'), 'minimum_outbound_bytes');
  validateInt64Token(rawFields.get('burst_minimum_outbound_bytes'), 'burst_minimum_outbound_bytes');
  for (const [field, [exclusiveMinimum, maximum]] of Object.entries(numberRanges)) {
    if (typeof payload[field] !== 'number' || !Number.isFinite(payload[field])
      || payload[field] <= exclusiveMinimum || payload[field] > maximum) {
      const inclusiveMinimum = field === 'outbound_to_inbound_ratio_threshold';
      if (inclusiveMinimum && payload[field] === exclusiveMinimum && Number.isFinite(payload[field])) continue;
      throw new ExfiltrationConfigurationError(field, `Enter a finite number ${inclusiveMinimum ? 'from' : 'greater than'} ${exclusiveMinimum} and at most ${maximum}.`);
    }
  }
  const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  for (const field of ['volume_severity', 'byte_rate_severity', 'asymmetry_severity', 'repeated_transfer_severity',
    'destination_concentration_severity', 'baseline_deviation_severity', 'burst_severity']) {
    if (!severities.includes(payload[field])) throw new ExfiltrationConfigurationError(field, `${field} must be LOW, MEDIUM, HIGH, or CRITICAL.`);
  }
  return payload;
}
