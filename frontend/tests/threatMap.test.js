import assert from 'node:assert/strict';
import test from 'node:test';
import { clusterThreatMapPoints, hasVerifiedLocation, isPublicRoutableIp, mapDataStatusMessage, matchesThreatMapFilters, mergeThreatMapEvents, normalizeThreatMapEvent } from '../src/lib/threatMap.js';

const validSource = {
  id: 'event-1', origin: 'sih26145', simulated: false, geolocation_verified: true,
  severity: 'HIGH', threat_class: 'SYN_FLOOD',
  source_provenance: 'LIVE_CAPTURE', location_role: 'SOURCE', location_ip: '8.8.8.8',
  source_ip: '8.8.8.8', destination_ip: '1.1.1.1', latitude: 37.386, longitude: -122.0838,
  geolocation_source: 'approved-local-geo-provider', timestamp: '2026-12-17T10:00:00Z',
};

test('public IP validator rejects private, loopback, link-local, documentation and reserved addresses', () => {
  for (const ip of ['10.0.0.1', '127.0.0.1', '169.254.1.1', '172.16.0.1', '192.168.1.1', '192.0.2.4', '198.51.100.10', '203.0.113.1', '224.0.0.1', '::1', 'fc00::1', 'fe80::1', '2001:db8::1']) {
    assert.equal(isPublicRoutableIp(ip), false, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111']) assert.equal(isPublicRoutableIp(ip), true, ip);
});

test('verified map coordinates must describe the stated public endpoint with provider provenance', () => {
  assert.equal(hasVerifiedLocation(validSource), true);
  assert.equal(hasVerifiedLocation({ ...validSource, location_ip: '1.1.1.1', location_role: 'DESTINATION' }), true);
  assert.equal(hasVerifiedLocation({ ...validSource, location_ip: '9.9.9.9' }), false);
  assert.equal(hasVerifiedLocation({ ...validSource, location_ip: '203.0.113.5' }), false);
  assert.equal(hasVerifiedLocation({ ...validSource, geolocation_source: '' }), false);
  assert.equal(hasVerifiedLocation({ ...validSource, latitude: 91 }), false);
  assert.equal(hasVerifiedLocation({ ...validSource, origin: 'attack_simulator', simulated: true }), false);
  assert.equal(hasVerifiedLocation({ ...validSource, source_provenance: 'SYNTHETIC_FIXTURE' }), false);
});

test('one real alert can render separate provenance-linked source and destination points', () => {
  const bothEnds = {
    ...validSource,
    locations: [
      { location_ip: '8.8.8.8', location_role: 'SOURCE', latitude: 37.386, longitude: -122.0838, geolocation_source: 'provider-A', geolocation_verified: true },
      { location_ip: '1.1.1.1', location_role: 'DESTINATION', latitude: -33.494, longitude: 143.2104, geolocation_source: 'provider-A', geolocation_verified: true },
    ],
  };
  assert.equal(mergeThreatMapEvents([], [bothEnds])[0].locations.length, 2);
});

test('live updates replace matching event IDs and never add invalid markers', () => {
  const updated = mergeThreatMapEvents([validSource], [
    { ...validSource, severity: 'CRITICAL' },
    { ...validSource, id: 'fake', simulated: true },
  ]);
  assert.equal(updated.length, 1);
  assert.equal(updated[0].severity, 'CRITICAL');
});

test('historical and socket forms of the same flow observation do not create duplicate markers', () => {
  const historical = { ...validSource, id: 'threat-event-1', event_id: 1, flow_id: 'flow-7' };
  const socketEvent = { ...validSource, id: undefined, alert_id: 'alert-9', flow_id: 'flow-7', timestamp: '2026-12-17T10:00:00.000Z' };
  assert.equal(mergeThreatMapEvents([historical], [socketEvent]).length, 1);
});

test('map status distinguishes unavailable geolocation from an empty detections list', () => {
  assert.match(mapDataStatusMessage('GEOLOCATION_UNAVAILABLE', { operational_events_matching_filters: 5 }), /5 persisted event/);
  assert.match(mapDataStatusMessage('EMPTY', {}), /No eligible persisted/);
});

test('live map updates respect the selected event filters', () => {
  assert.equal(matchesThreatMapFilters(validSource, { severity: 'HIGH', sourceType: 'LIVE_CAPTURE' }), true);
  assert.equal(matchesThreatMapFilters(validSource, { severity: 'LOW' }), false);
  assert.equal(matchesThreatMapFilters(validSource, { sourceType: 'OFFLINE_REPLAY' }), false);
});

test('real events without verified locations remain visible with a specific reason', () => {
  const event = normalizeThreatMapEvent({
    origin: 'sih26145', source_module: 'FEATURE3', event_id: 'alert-unknown',
    source_provenance: 'LIVE_CAPTURE', location_status: 'UNKNOWN',
    location_reason: 'GEOLOCATION_PROVIDER_UNCONFIGURED', source_ip: '10.0.0.8',
    destination_ip: '203.0.113.10', locations: [], threat_class: 'SYN_FLOOD', severity: 'HIGH',
  });
  assert.equal(event.id, 'event:FEATURE3:alert-unknown');
  assert.equal(event.location_status, 'UNKNOWN');
  assert.equal(event.location_reason, 'GEOLOCATION_PROVIDER_UNCONFIGURED');
  assert.deepEqual(event.locations, []);
});

test('incident source and destination locations validate against endpoint arrays', () => {
  const event = normalizeThreatMapEvent({
    origin: 'sih26145', source_module: 'FEATURE11', event_id: 'incident-1',
    source_provenance: 'OFFLINE_REPLAY', source_ip: null, destination_ip: null,
    source_ips: ['8.8.8.8'], destination_ips: ['1.1.1.1'],
    locations: [
      { location_ip: '8.8.8.8', location_role: 'SOURCE', latitude: 37, longitude: -122, geolocation_source: 'local', geolocation_verified: true, precision: 'CITY', accuracy: 'APPROXIMATE' },
      { location_ip: '1.1.1.1', location_role: 'DESTINATION', latitude: -33, longitude: 151, geolocation_source: 'local', geolocation_verified: true, precision: 'REGION', accuracy: 'APPROXIMATE' },
    ],
  });
  assert.equal(event.locations.length, 2);
  assert.equal(event.locations[0].precision, 'CITY');
  assert.equal(event.locations[1].location_role, 'DESTINATION');
});

test('cluster markers group dense points without replacing original coordinates', () => {
  const points = [
    { id: 'one', latitude: 10.1, longitude: 20.1 },
    { id: 'two', latitude: 10.2, longitude: 20.2 },
    { id: 'three', latitude: -40, longitude: 120 },
  ];
  const clusters = clusterThreatMapPoints(points, 4);
  assert.equal(clusters.length, 2);
  const shared = clusters.find((cluster) => cluster.cluster_size === 2);
  assert.deepEqual(shared.cluster_event_ids, ['one', 'two']);
  assert.deepEqual([shared.latitude, shared.longitude], [10.1, 20.1]);
});
