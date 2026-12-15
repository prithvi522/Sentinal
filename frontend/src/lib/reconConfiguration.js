export class ReconConfigurationPayloadError extends Error {
  constructor(path, message) {
    super(message);
    this.name = 'ReconConfigurationPayloadError';
    this.path = path;
  }
}

export const MAX_RECON_METRICS_INTERVAL_PACKETS = 1_000_000;
const supportedWindows = new Set([1, 5, 10, 60]);
const detectorNames = new Set([
  'tcp_port_scan', 'horizontal_scan', 'vertical_scan', 'udp_scan', 'host_discovery',
]);
const detectorSchemas = {
  tcp_port_scan: {
    integerFields: { minimum_unique_destination_ports: [2, 65535] },
    numberFields: { minimum_port_exploration_rate: [0, 65535] },
    thresholdFields: ['minimum_unique_destination_ports', 'minimum_port_exploration_rate'],
  },
  horizontal_scan: {
    integerFields: { minimum_unique_destination_hosts: [2, 10_000_000] },
    numberFields: {
      minimum_host_exploration_rate: [0, 10_000_000],
      minimum_dominant_destination_port_share: [0, 1],
    },
    thresholdFields: ['minimum_unique_destination_hosts', 'minimum_host_exploration_rate'],
  },
  vertical_scan: {
    integerFields: { minimum_unique_destination_ports: [2, 65535] },
    numberFields: { minimum_port_exploration_rate: [0, 65535] },
    thresholdFields: ['minimum_unique_destination_ports', 'minimum_port_exploration_rate'],
  },
  udp_scan: {
    integerFields: {
      minimum_unique_destination_ports: [2, 65535],
      minimum_unique_destination_hosts: [2, 10_000_000],
    },
    numberFields: { minimum_port_entropy_bits: [0, 16] },
    inclusiveMinimumFields: new Set(['minimum_port_entropy_bits']),
    thresholdFields: [
      'minimum_unique_destination_ports', 'minimum_unique_destination_hosts', 'minimum_port_entropy_bits',
    ],
  },
  host_discovery: {
    integerFields: { minimum_unique_destination_hosts: [2, 10_000_000] },
    numberFields: { minimum_host_exploration_rate: [0, 10_000_000] },
    thresholdFields: ['minimum_unique_destination_hosts', 'minimum_host_exploration_rate'],
    protocols: true,
  },
};
const commonDetectorFields = new Set(['enabled', 'minimum_packets', 'severity']);
const severityValues = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const requiredFields = [
  'observation_windows_seconds', 'alert_cooldown_seconds', 'deduplication_scope',
];

function validateDetector(name, configuration) {
  const path = (field) => `${name}.${field}`;
  if (typeof configuration.enabled !== 'boolean') {
    throw new ReconConfigurationPayloadError(path('enabled'), 'enabled must be true or false.');
  }

  const allowedFields = new Set([
    ...commonDetectorFields,
    ...Object.keys(detectorSchemas[name].integerFields),
    ...Object.keys(detectorSchemas[name].numberFields),
    ...(detectorSchemas[name].protocols ? ['protocols'] : []),
  ]);
  const unexpected = Object.keys(configuration).find((field) => !allowedFields.has(field));
  if (unexpected) {
    throw new ReconConfigurationPayloadError(path(unexpected), 'This field is not declared by the Feature 4 backend schema.');
  }

  const integerFields = {
    minimum_packets: [1, 10_000_000],
    ...detectorSchemas[name].integerFields,
  };
  for (const [field, [minimum, maximum]] of Object.entries(integerFields)) {
    const value = configuration[field];
    if (value !== undefined && value !== null
      && (!Number.isInteger(value) || value < minimum || value > maximum)) {
      throw new ReconConfigurationPayloadError(path(field), `Enter a whole number from ${minimum} to ${maximum}.`);
    }
  }
  if (configuration.severity !== undefined && configuration.severity !== null
    && !severityValues.has(configuration.severity)) {
    throw new ReconConfigurationPayloadError(path('severity'), 'Choose LOW, MEDIUM, HIGH, or CRITICAL.');
  }
  for (const [field, [exclusiveMinimum, maximum]] of Object.entries(detectorSchemas[name].numberFields)) {
    const value = configuration[field];
    const invalidMinimum = detectorSchemas[name].inclusiveMinimumFields?.has(field)
      ? value < exclusiveMinimum : value <= exclusiveMinimum;
    if (value !== undefined && value !== null
      && (typeof value !== 'number' || !Number.isFinite(value)
        || invalidMinimum || value > maximum)) {
      throw new ReconConfigurationPayloadError(path(field), `Enter a number greater than ${exclusiveMinimum} and at most ${maximum}.`);
    }
  }

  if (detectorSchemas[name].protocols && configuration.protocols !== undefined && configuration.protocols !== null) {
    const protocols = configuration.protocols;
    if (!Array.isArray(protocols) || protocols.length < 1 || protocols.length > 16
      || protocols.some((item) => typeof item !== 'string' || !item.trim() || item.trim().length > 16)
      || new Set(protocols.map((item) => typeof item === 'string' ? item.trim().toUpperCase() : item)).size !== protocols.length) {
      throw new ReconConfigurationPayloadError(path('protocols'), 'Provide 1 to 16 unique, non-empty protocol names of at most 16 characters.');
    }
    configuration.protocols = protocols.map((item) => item.trim().toUpperCase());
  }

  if (configuration.enabled) {
    if (configuration.minimum_packets === undefined || configuration.minimum_packets === null) {
      throw new ReconConfigurationPayloadError(path('minimum_packets'), 'Enabled detectors require minimum_packets.');
    }
    if (configuration.severity === undefined || configuration.severity === null) {
      throw new ReconConfigurationPayloadError(path('severity'), 'Enabled detectors require severity.');
    }
    if (!detectorSchemas[name].thresholdFields.some((field) => configuration[field] !== undefined && configuration[field] !== null)) {
      throw new ReconConfigurationPayloadError(name, 'Configure at least one supported detector threshold.');
    }
    if (detectorSchemas[name].protocols && !configuration.protocols?.length) {
      throw new ReconConfigurationPayloadError(path('protocols'), 'Enabled host discovery requires explicitly selected protocols.');
    }
  }
}

export function parseReconMetricsPublishIntervalPackets(value) {
  const text = value === null || value === undefined ? '' : String(value).trim();
  if (!text) {
    throw new ReconConfigurationPayloadError(
      'metrics_publish_interval_packets',
      'Enter a packet count. This administrator setting is required and has no default.',
    );
  }
  if (!/^\d+$/.test(text)) {
    throw new ReconConfigurationPayloadError(
      'metrics_publish_interval_packets',
      'Enter a whole number of packets; decimals and non-numeric values are not accepted.',
    );
  }
  const count = Number(text);
  if (!Number.isSafeInteger(count) || count < 1 || count > MAX_RECON_METRICS_INTERVAL_PACKETS) {
    throw new ReconConfigurationPayloadError(
      'metrics_publish_interval_packets',
      `Enter a value between 1 and ${MAX_RECON_METRICS_INTERVAL_PACKETS.toLocaleString()} packets.`,
    );
  }
  return count;
}

/** Map the old editor shape to the exact strict Feature 4 API schema. */
export function buildReconConfigurationPayload(input, packetIntervalInput) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ReconConfigurationPayloadError('configuration', 'Configuration must be a JSON object.');
  }

  const payload = { ...input };
  const notices = [];
  for (const [legacy, canonical] of [
    ['sliding_windows', 'observation_windows_seconds'],
    ['cooldown_seconds', 'alert_cooldown_seconds'],
  ]) {
    if (!Object.hasOwn(payload, legacy)) continue;
    if (Object.hasOwn(payload, canonical)) {
      throw new ReconConfigurationPayloadError(legacy, `Provide only ${canonical}; both names were supplied.`);
    }
    payload[canonical] = payload[legacy];
    delete payload[legacy];
  }

  if (Object.hasOwn(payload, 'metrics_interval_seconds')) {
    throw new ReconConfigurationPayloadError(
      'metrics_interval_seconds',
      'This time-based field is unsupported and cannot be converted. Remove it and enter the packet count separately.',
    );
  }

  if (Object.hasOwn(payload, 'detectors')) {
    const legacyDetectors = payload.detectors;
    if (!legacyDetectors || typeof legacyDetectors !== 'object' || Array.isArray(legacyDetectors)) {
      throw new ReconConfigurationPayloadError('detectors', 'detectors must be an object keyed by detector name.');
    }
    for (const [legacyName, configuration] of Object.entries(legacyDetectors)) {
      const canonicalName = legacyName === 'port_scan' ? 'tcp_port_scan' : legacyName;
      if (!detectorNames.has(canonicalName)) {
        throw new ReconConfigurationPayloadError(`detectors.${legacyName}`, 'This detector is not declared by the Feature 4 backend schema.');
      }
      if (Object.hasOwn(payload, canonicalName)) {
        throw new ReconConfigurationPayloadError(`detectors.${legacyName}`, `Provide ${canonicalName} once, either top-level or inside detectors.`);
      }
      payload[canonicalName] = configuration;
    }
    delete payload.detectors;
  }

  for (const name of requiredFields) {
    if (!Object.hasOwn(payload, name) || payload[name] === null || payload[name] === '') {
      throw new ReconConfigurationPayloadError(name, `${name} is required.`);
    }
  }

  if (!Array.isArray(payload.observation_windows_seconds)
    || !payload.observation_windows_seconds.length
    || payload.observation_windows_seconds.some((value) => !Number.isInteger(value) || !supportedWindows.has(value))
    || new Set(payload.observation_windows_seconds).size !== payload.observation_windows_seconds.length) {
    throw new ReconConfigurationPayloadError(
      'observation_windows_seconds',
      'Use unique supported integer windows: 1, 5, 10, or 60 seconds.',
    );
  }
  if (!Number.isInteger(payload.alert_cooldown_seconds)
    || payload.alert_cooldown_seconds < 0 || payload.alert_cooldown_seconds > 86400) {
    throw new ReconConfigurationPayloadError(
      'alert_cooldown_seconds',
      'Enter a whole number from 0 to 86400 seconds.',
    );
  }
  if (!['source_category', 'source_destination_category'].includes(payload.deduplication_scope)) {
    throw new ReconConfigurationPayloadError(
      'deduplication_scope',
      'Choose source_category or source_destination_category.',
    );
  }

  const packetCount = parseReconMetricsPublishIntervalPackets(packetIntervalInput);
  if (Object.hasOwn(payload, 'metrics_publish_interval_packets')
    && payload.metrics_publish_interval_packets !== packetCount) {
    notices.push('The explicit Metrics Publishing Interval (Packets) input is used for metrics_publish_interval_packets.');
  }
  payload.metrics_publish_interval_packets = packetCount;

  const allowedFields = new Set([...requiredFields, 'metrics_publish_interval_packets', ...detectorNames]);
  const unexpected = Object.keys(payload).find((key) => !allowedFields.has(key));
  if (unexpected) {
    throw new ReconConfigurationPayloadError(unexpected, `${unexpected} is not declared by the Feature 4 backend schema.`);
  }
  for (const name of detectorNames) {
    const configuration = payload[name];
    if (configuration !== undefined && configuration !== null
      && (typeof configuration !== 'object' || Array.isArray(configuration))) {
      throw new ReconConfigurationPayloadError(name, `${name} must be a detector configuration object or null.`);
    }
    if (configuration !== undefined && configuration !== null) {
      payload[name] = {
        ...configuration,
        ...(Array.isArray(configuration.protocols) ? { protocols: [...configuration.protocols] } : {}),
      };
      validateDetector(name, payload[name]);
    }
  }
  if (![...detectorNames].some((name) => payload[name]?.enabled === true)) {
    throw new ReconConfigurationPayloadError('configuration', 'Enable and configure at least one reconnaissance detector.');
  }

  return { payload, notices };
}
