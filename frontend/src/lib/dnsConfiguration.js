export class DnsConfigurationPayloadError extends Error {
  constructor(path, message) {
    super(message);
    this.name = 'DnsConfigurationPayloadError';
    this.path = path;
  }
}

const commonRequired = [
  'enabled', 'dga_enabled', 'tunnelling_enabled', 'observation_windows_seconds', 'minimum_dns_queries',
  'ngram_sizes', 'dga_minimum_severity', 'tunnelling_minimum_severity', 'alert_cooldown_seconds',
  'deduplication_scope', 'metrics_publish_interval_packets', 'maximum_retained_observations', 'maximum_retained_alerts',
];
const dgaRequired = [
  'dga_entropy_threshold', 'dga_digit_ratio_threshold', 'dga_maximum_vowel_ratio',
  'dga_rare_ngram_ratio_threshold', 'dga_minimum_label_length', 'dga_minimum_indicators',
];
const tunnelRequired = [
  'tunnelling_maximum_label_length', 'tunnelling_maximum_query_length', 'tunnelling_minimum_unique_subdomains',
  'tunnelling_minimum_queries_per_second', 'tunnelling_label_entropy_threshold',
  'tunnelling_txt_query_proportion_threshold', 'tunnelling_minimum_indicators',
];
const anomalyThresholds = [
  'query_anomaly_minimum_malformed_packets', 'query_anomaly_minimum_invalid_query_names',
  'query_anomaly_minimum_empty_questions',
];
const optional = [...dgaRequired, ...tunnelRequired];
const integers = {
  minimum_dns_queries: [2, 1_000_000], alert_cooldown_seconds: [0, 86_400],
  metrics_publish_interval_packets: [1, 1_000_000], maximum_retained_observations: [100, 250_000],
  maximum_retained_alerts: [1, 100_000], dga_minimum_label_length: [1, 63], dga_minimum_indicators: [1, 5],
  tunnelling_maximum_label_length: [1, 63], tunnelling_maximum_query_length: [1, 253],
  tunnelling_minimum_unique_subdomains: [2, 1_000_000], tunnelling_minimum_indicators: [1, 6],
  query_anomaly_minimum_malformed_packets: [1, 1_000_000],
  query_anomaly_minimum_invalid_query_names: [1, 1_000_000],
  query_anomaly_minimum_empty_questions: [1, 1_000_000],
};
const ratios = ['dga_digit_ratio_threshold', 'dga_maximum_vowel_ratio', 'dga_rare_ngram_ratio_threshold', 'tunnelling_txt_query_proportion_threshold'];
const entropies = ['dga_entropy_threshold', 'tunnelling_label_entropy_threshold'];
const severities = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const detectorEnabled = (field, input) => field.startsWith('dga_') ? input.dga_enabled : input.tunnelling_enabled;

export function buildDnsConfigurationPayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new DnsConfigurationPayloadError('configuration', 'Configuration must be a JSON object.');
  }
  const allowed = new Set([...commonRequired, ...optional, 'tunnelling_minimum_queries_per_second',
    ...anomalyThresholds, 'query_anomaly_enabled', 'query_anomaly_minimum_severity']);
  const unexpected = Object.keys(input).find((key) => !allowed.has(key));
  if (unexpected) throw new DnsConfigurationPayloadError(unexpected, `${unexpected} is not declared by the Feature 6 configuration schema.`);
  for (const field of commonRequired) {
    if (!Object.hasOwn(input, field) || input[field] === null || input[field] === '') {
      throw new DnsConfigurationPayloadError(field, `${field} is required.`);
    }
  }
  for (const field of ['enabled', 'dga_enabled', 'tunnelling_enabled']) {
    if (typeof input[field] !== 'boolean') throw new DnsConfigurationPayloadError(field, `${field} must be true or false.`);
  }
  if (Object.hasOwn(input, 'query_anomaly_enabled') && typeof input.query_anomaly_enabled !== 'boolean') {
    throw new DnsConfigurationPayloadError('query_anomaly_enabled', 'query_anomaly_enabled must be true or false when supplied.');
  }
  const queryAnomalyEnabled = input.query_anomaly_enabled === true;
  if (input.enabled !== (input.dga_enabled || input.tunnelling_enabled || queryAnomalyEnabled)) {
    throw new DnsConfigurationPayloadError('enabled', 'Enable at least one detector and keep enabled=true, or disable all detectors.');
  }
  if (!Array.isArray(input.observation_windows_seconds) || !input.observation_windows_seconds.length
    || input.observation_windows_seconds.length > 16
    || input.observation_windows_seconds.some((value) => !Number.isInteger(value) || value < 1 || value > 86_400)
    || new Set(input.observation_windows_seconds).size !== input.observation_windows_seconds.length) {
    throw new DnsConfigurationPayloadError('observation_windows_seconds', 'Enter 1 to 16 unique whole-second windows from 1 to 86400.');
  }
  if (!Array.isArray(input.ngram_sizes) || !input.ngram_sizes.length || input.ngram_sizes.some((value) => ![2, 3].includes(value))
    || new Set(input.ngram_sizes).size !== input.ngram_sizes.length) {
    throw new DnsConfigurationPayloadError('ngram_sizes', 'Select unique supported character n-gram sizes 2 and/or 3.');
  }
  for (const field of [...(input.dga_enabled ? dgaRequired : []), ...(input.tunnelling_enabled ? tunnelRequired : [])]) {
    if (!Object.hasOwn(input, field) || input[field] === null || input[field] === '') {
      throw new DnsConfigurationPayloadError(field, `${field} is required for its enabled detector.`);
    }
  }
  for (const [field, [minimum, maximum]] of Object.entries(integers)) {
    if (!Object.hasOwn(input, field)) {
      if (optional.includes(field) && !(field.startsWith('dga_') ? input.dga_enabled : input.tunnelling_enabled)) continue;
      if (anomalyThresholds.includes(field)) continue;
      throw new DnsConfigurationPayloadError(field, `${field} is required.`);
    }
    if (input[field] === null && optional.includes(field) && !(field.startsWith('dga_') ? input.dga_enabled : input.tunnelling_enabled)) continue;
    if (input[field] === null && anomalyThresholds.includes(field)) continue;
    if (!Number.isInteger(input[field]) || input[field] < minimum || input[field] > maximum) {
      throw new DnsConfigurationPayloadError(field, `Enter a whole number from ${minimum} to ${maximum}.`);
    }
  }
  for (const field of ratios) {
    if ((input[field] === undefined || input[field] === null) && !detectorEnabled(field, input)) continue;
    if (typeof input[field] !== 'number' || !Number.isFinite(input[field]) || input[field] < 0 || input[field] > 1) {
      throw new DnsConfigurationPayloadError(field, 'Enter a number from 0 to 1.');
    }
  }
  for (const field of entropies) {
    if ((input[field] === undefined || input[field] === null) && !detectorEnabled(field, input)) continue;
    if (typeof input[field] !== 'number' || !Number.isFinite(input[field]) || input[field] < 0 || input[field] > 8) {
      throw new DnsConfigurationPayloadError(field, 'Enter an entropy threshold from 0 to 8 bits per character.');
    }
  }
  if (input.tunnelling_enabled && (typeof input.tunnelling_minimum_queries_per_second !== 'number'
    || !Number.isFinite(input.tunnelling_minimum_queries_per_second) || input.tunnelling_minimum_queries_per_second <= 0
    || input.tunnelling_minimum_queries_per_second > 1_000_000)) {
    throw new DnsConfigurationPayloadError('tunnelling_minimum_queries_per_second', 'Enter a positive query rate up to 1000000 per second.');
  }
  if (input.deduplication_scope !== 'source_domain_category') {
    throw new DnsConfigurationPayloadError('deduplication_scope', 'deduplication_scope must be source_domain_category.');
  }
  for (const field of ['dga_minimum_severity', 'tunnelling_minimum_severity']) {
    if (!severities.has(input[field])) throw new DnsConfigurationPayloadError(field, 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
  }
  if (queryAnomalyEnabled && !severities.has(input.query_anomaly_minimum_severity)) {
    throw new DnsConfigurationPayloadError('query_anomaly_minimum_severity', 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
  }
  if (queryAnomalyEnabled && !anomalyThresholds.some((field) => Number.isInteger(input[field]) && input[field] > 0)) {
    throw new DnsConfigurationPayloadError(anomalyThresholds[0], 'Set at least one positive per-window DNS query anomaly count threshold.');
  }
  return { ...input, observation_windows_seconds: [...input.observation_windows_seconds], ngram_sizes: [...input.ngram_sizes] };
}
