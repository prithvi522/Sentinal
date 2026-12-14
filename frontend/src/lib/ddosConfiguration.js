export class DdosConfigurationPayloadError extends Error {
  constructor(path, message) {
    super(message);
    this.name = 'DdosConfigurationPayloadError';
    this.path = path;
  }
}

export const MAX_METRICS_PUBLISH_INTERVAL_PACKETS = 1_000_000;

export function parseMetricsPublishIntervalPackets(value) {
  const text = value === null || value === undefined ? '' : String(value).trim();
  if (!text) {
    throw new DdosConfigurationPayloadError(
      'metrics_publish_interval_packets',
      'Enter a packet count. This field is required and has no default.',
    );
  }
  if (!/^\d+$/.test(text)) {
    throw new DdosConfigurationPayloadError(
      'metrics_publish_interval_packets',
      'Enter a whole number of packets; decimals and non-numeric values are not accepted.',
    );
  }
  const packetCount = Number(text);
  if (!Number.isSafeInteger(packetCount) || packetCount < 1 || packetCount > MAX_METRICS_PUBLISH_INTERVAL_PACKETS) {
    throw new DdosConfigurationPayloadError(
      'metrics_publish_interval_packets',
      `Enter a value between 1 and ${MAX_METRICS_PUBLISH_INTERVAL_PACKETS.toLocaleString()} packets.`,
    );
  }
  return packetCount;
}

/** Convert the earlier editor shape to the strict backend schema without supplying values. */
export function normalizeDdosConfiguration(input, metricsPublishIntervalPackets) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new DdosConfigurationPayloadError('configuration', 'Configuration must be a JSON object.');
  }

  const payload = { ...input };
  const aliases = [
    ['observation_window_seconds', 'observation_windows_seconds'],
    ['cooldown_seconds', 'alert_cooldown_seconds'],
  ];

  for (const [legacyName, canonicalName] of aliases) {
    if (!Object.hasOwn(payload, legacyName)) continue;
    if (Object.hasOwn(payload, canonicalName)) {
      throw new DdosConfigurationPayloadError(legacyName, `Provide only ${canonicalName}; both names were supplied.`);
    }
    const value = payload[legacyName];
    payload[canonicalName] = legacyName === 'observation_window_seconds' && !Array.isArray(value)
      ? [value]
      : value;
    delete payload[legacyName];
  }

  if (Object.hasOwn(payload, 'metrics_publishing_interval_seconds')) {
    throw new DdosConfigurationPayloadError(
      'metrics_publishing_interval_seconds',
      'The backend publishes metrics after a packet count, not a time interval. Supply metrics_publish_interval_packets explicitly; seconds cannot be converted to packets without inventing a rate.',
    );
  }
  if (metricsPublishIntervalPackets !== undefined) {
    if (Object.hasOwn(payload, 'metrics_publish_interval_packets')
      && payload.metrics_publish_interval_packets !== metricsPublishIntervalPackets) {
      throw new DdosConfigurationPayloadError(
        'metrics_publish_interval_packets',
        'The packet count in the field must match metrics_publish_interval_packets in the JSON.',
      );
    }
    payload.metrics_publish_interval_packets = metricsPublishIntervalPackets;
  }

  if (Object.hasOwn(payload, 'detectors')) {
    const detectors = payload.detectors;
    if (!detectors || typeof detectors !== 'object' || Array.isArray(detectors)) {
      throw new DdosConfigurationPayloadError('detectors', 'detectors must be an object keyed by detector name.');
    }
    for (const [name, configuration] of Object.entries(detectors)) {
      if (Object.hasOwn(payload, name)) {
        throw new DdosConfigurationPayloadError(`detectors.${name}`, `Provide ${name} either inside detectors or at the top level, not both.`);
      }
      // Preserve every nested value and let the backend validate its threshold schema.
      payload[name] = configuration;
    }
    delete payload.detectors;
  }

  return payload;
}
