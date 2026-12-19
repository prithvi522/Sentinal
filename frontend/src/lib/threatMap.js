const SYNTHETIC_PROVENANCE = new Set(['SYNTHETIC_FIXTURE', 'DEMO', 'SIMULATED', 'ATTACK_SIMULATOR']);

export function isPublicRoutableIp(value) {
  if (typeof value !== 'string' || value.includes('%')) return false;
  const input = value.trim().toLowerCase();
  if (!input) return false;

  if (!input.includes(':')) {
    const parts = input.split('.');
    if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return false;
    const octets = parts.map(Number);
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && ((b === 0 && c === 0) || (b === 0 && c === 2) || b === 168 || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19) || a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }

  if ((input.match(/::/g) || []).length > 1 || !/^[0-9a-f:.]+$/.test(input)) return false;
  let normalized = input;
  const ipv4Tail = input.match(/(?:^|:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (ipv4Tail) {
    if (!isPublicRoutableIp(ipv4Tail[1])) return false;
    const octets = ipv4Tail[1].split('.').map(Number);
    normalized = input.slice(0, -ipv4Tail[1].length) + `${((octets[0] << 8) | octets[1]).toString(16)}:${((octets[2] << 8) | octets[3]).toString(16)}`;
  }

  const halves = normalized.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return false;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return false;
  const first = Number.parseInt(groups[0], 16);
  const second = Number.parseInt(groups[1], 16);
  // Map only globally routable unicast (2000::/3), excluding documentation.
  if (first < 0x2000 || first > 0x3fff) return false;
  if (first === 0x2001 && second === 0x0db8) return false;
  return true;
}

function hasVerifiedEndpointLocation(item) {
  if (item.geolocation_verified !== true) return false;
  const latitude = item.latitude ?? item.lat;
  const longitude = item.longitude ?? item.lon;
  const role = String(item.location_role || '').toUpperCase();
  const endpointIp = role === 'DESTINATION'
    ? item.destination_ip || (item.destination_ips || []).includes(item.location_ip) && item.location_ip
    : role === 'IOC_MATCH'
      ? item.ioc_ip
      : item.source_ip || (item.source_ips || []).includes(item.location_ip) && item.location_ip;
  return Number.isFinite(latitude)
    && latitude >= -90 && latitude <= 90
    && Number.isFinite(longitude)
    && longitude >= -180 && longitude <= 180
    && isPublicRoutableIp(item.location_ip)
    && item.location_ip === endpointIp
    && typeof item.geolocation_source === 'string'
    && item.geolocation_source.trim().length > 0;
}

export function hasVerifiedLocation(item) {
  if (!item || item.origin !== 'sih26145' || item.simulated === true) return false;
  if (SYNTHETIC_PROVENANCE.has(String(item.source_provenance || '').toUpperCase())) return false;
  const locations = Array.isArray(item.locations) ? item.locations : [item];
  return locations.some((location) => hasVerifiedEndpointLocation({ ...item, ...location }));
}

export function normalizeThreatMapEvent(item) {
  if (!item || item.origin !== 'sih26145' || item.simulated === true) return null;
  if (SYNTHETIC_PROVENANCE.has(String(item.source_provenance || '').toUpperCase())) return null;
  const rawLocations = Array.isArray(item.locations) ? item.locations : [item];
  const locations = rawLocations
    .map((location) => ({ ...item, ...location }))
    .filter(hasVerifiedEndpointLocation)
    .map((location) => ({
      location_ip: location.location_ip,
      location_role: location.location_role,
      latitude: location.latitude ?? location.lat,
      longitude: location.longitude ?? location.lon,
      country: location.country,
      country_code: location.country_code,
      city: location.city,
      region: location.region,
      geolocation_source: location.geolocation_source,
      precision: location.precision || 'UNKNOWN',
      accuracy: location.accuracy || 'UNKNOWN',
      accuracy_radius_km: location.accuracy_radius_km ?? null,
      geolocation_verified: true,
    }));
  const timestamp = item.timestamp || item.recorded_at || '';
  const parsedTimestamp = Date.parse(timestamp);
  const stableTimestamp = Number.isFinite(parsedTimestamp) ? new Date(parsedTimestamp).toISOString() : timestamp;
  const sourceModule = item.source_module || item.detection_engine || 'SIH_EVENT';
  const sourceRecordId = item.event_id || item.alert_id || item.id;
  const identity = item.flow_id && item.threat_class && stableTimestamp
    ? `flow:${sourceModule}:${item.flow_id}|class:${item.threat_class}|at:${stableTimestamp}`
    : `event:${sourceModule}:${sourceRecordId || `${item.flow_id || 'unknown'}:${stableTimestamp}`}`;
  const primary = locations[0] || {};
  return {
    ...item,
    id: String(identity),
    ...primary,
    locations,
    location_status: locations.length ? 'VERIFIED' : (item.location_status || 'UNKNOWN'),
    location_reason: locations.length ? null : (item.location_reason || 'LOCATION_NOT_VERIFIED'),
    timestamp: timestamp || undefined,
    source_provenance: item.source_provenance || 'HISTORICAL',
  };
}

export function mergeThreatMapEvents(current, incoming, limit = 500) {
  const byId = new Map();
  for (const candidate of current) {
    const item = normalizeThreatMapEvent(candidate);
    if (item) byId.set(item.id, item);
  }
  for (const candidate of incoming) {
    const item = normalizeThreatMapEvent(candidate);
    if (item) byId.set(item.id, { ...byId.get(item.id), ...item });
  }
  return [...byId.values()]
    .sort((a, b) => Date.parse(b.timestamp || b.recorded_at || 0) - Date.parse(a.timestamp || a.recorded_at || 0))
    .slice(0, limit);
}

export function matchesThreatMapFilters(item, filters = {}) {
  if (filters.severity && item.severity !== filters.severity) return false;
  if (filters.threatClass && !String(item.threat_class || '').toLowerCase().includes(filters.threatClass.trim().toLowerCase())) return false;
  if (filters.sourceType && item.source_provenance !== filters.sourceType) return false;
  if (filters.engine && String(item.source_module || item.detection_engine || '').toUpperCase() !== filters.engine) return false;
  if (filters.since) {
    const timestamp = Date.parse(item.timestamp || item.recorded_at || '');
    const earliest = Date.parse(filters.since);
    if (!Number.isFinite(timestamp) || !Number.isFinite(earliest) || timestamp < earliest) return false;
  }
  return true;
}

export function clusterThreatMapPoints(points, cellSize = 4) {
  const clusters = new Map();
  for (const point of points) {
    if (!Number.isFinite(point.latitude) || !Number.isFinite(point.longitude)) continue;
    const key = `${Math.floor(point.latitude / cellSize)}:${Math.floor(point.longitude / cellSize)}`;
    const current = clusters.get(key) || [];
    current.push(point);
    clusters.set(key, current);
  }
  return [...clusters.entries()].map(([key, members]) => {
    const representative = members[0];
    return {
      ...representative,
      cluster_id: key,
      cluster_size: members.length,
      cluster_event_ids: [...new Set(members.map((point) => point.id))],
      // Keep the cluster anchored to an observed provider coordinate. The
      // marker is a grouped display of real points, never a derived location.
    };
  });
}

export function mapDataStatusMessage(status, counts = {}) {
  const events = counts.operational_events_matching_filters || 0;
  const unknown = counts.events_without_verified_location || 0;
  if (status === 'AVAILABLE') return `${events} persisted event(s) loaded; ${counts.geolocated_events_returned || 0} have verified locations.`;
  if (status === 'PARTIAL') return `${counts.geolocated_events_returned || 0} verified locations shown; ${unknown} persisted event(s) remain visible without verified locations.`;
  if (status === 'GEOLOCATION_UNAVAILABLE') return `${events} persisted event(s) are shown, but none has verified public-IP coordinates. Unknown events remain in the list.`;
  if (status === 'EMPTY' && counts.records_scanned > 0) return 'No persisted operational events match these filters.';
  return 'No eligible persisted operational events are available for the selected filters.';
}
