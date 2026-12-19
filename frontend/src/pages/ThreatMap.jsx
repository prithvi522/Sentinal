import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { ComposableMap, Geographies, Geography, Line, Marker, ZoomableGroup } from 'react-simple-maps';
import { CalendarDays, Filter, Globe2, MapPin, Radio, RefreshCw, ShieldAlert, ZoomIn, ZoomOut } from 'lucide-react';
import AppShell from '../components/AppShell';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { clusterThreatMapPoints, mapDataStatusMessage, mergeThreatMapEvents, normalizeThreatMapEvent } from '../lib/threatMap';

const geoUrl = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';
const colors = { CRITICAL: '#fb7185', HIGH: '#fb923c', MEDIUM: '#fbbf24', LOW: '#34d399' };
const ranges = { all: null, '24h': 24, '7d': 24 * 7, '30d': 24 * 30 };
const PAGE_SIZE = 100;

function dateLabel(value) {
  if (!value) return 'Timestamp unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Timestamp unavailable' : date.toLocaleString();
}

function sourceLabel(value) {
  return value || 'HISTORICAL — capture provenance unavailable';
}

function locationLabel(location) {
  return [location.city, location.region, location.country].filter(Boolean).join(', ') || 'Location unavailable';
}

export default function ThreatMap() {
  const [events, setEvents] = useState([]);
  const [mapResponse, setMapResponse] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [severity, setSeverity] = useState('');
  const [threatClass, setThreatClass] = useState('');
  const [engine, setEngine] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [timeRange, setTimeRange] = useState('all');
  const [nextOffset, setNextOffset] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdatedAt, setLastUpdatedAt] = useState(null);
  const [socketStatus, setSocketStatus] = useState('CONNECTING');
  const [mapGeometry, setMapGeometry] = useState(null);
  const [mapGeometryError, setMapGeometryError] = useState('');
  const [mapRetry, setMapRetry] = useState(0);
  const [zoom, setZoom] = useState(1);
  const loadPageRef = useRef(null);
  const reloadTimer = useRef(null);
  const eventsRef = useRef(events);
  eventsRef.current = events;

  const since = useMemo(() => {
    const hours = ranges[timeRange];
    return hours ? new Date(Date.now() - hours * 60 * 60 * 1000).toISOString() : '';
  }, [timeRange]);
  const queryParams = useMemo(() => ({
    limit: PAGE_SIZE,
    ...(severity ? { severity } : {}),
    ...(threatClass.trim() ? { threat_class: threatClass.trim() } : {}),
    ...(engine ? { engine } : {}),
    ...(sourceType ? { source_type: sourceType } : {}),
    ...(since ? { since } : {}),
  }), [severity, threatClass, engine, sourceType, since]);

  const loadPage = useCallback(async ({ offset = 0, append = false, showLoading = false } = {}) => {
    if (showLoading) setLoading(true);
    if (append) setLoadingOlder(true);
    setError('');
    try {
      const { data } = await api.get('/threats/map', { params: { ...queryParams, offset } });
      const page = Array.isArray(data?.items) ? data.items.map(normalizeThreatMapEvent).filter(Boolean) : [];
      setMapResponse(data);
      setEvents((current) => append ? mergeThreatMapEvents(current, page, 500) : page);
      setSelectedEventId((current) => page.some((item) => item.id === current)
        ? current
        : append && current && eventsRef.current.some((item) => item.id === current)
          ? current
          : page[0]?.id || null);
      setNextOffset(data?.counts?.has_more ? data?.counts?.next_offset ?? null : null);
      setLastUpdatedAt(new Date().toISOString());
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || requestError?.message || 'Threat map events could not be loaded.');
    } finally {
      setLoading(false);
      setLoadingOlder(false);
    }
  }, [queryParams]);

  useEffect(() => { loadPageRef.current = loadPage; }, [loadPage]);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    setMapGeometryError('');
    fetch(geoUrl, { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Map outline provider returned HTTP ${response.status}.`);
        return response.json();
      })
      .then((data) => {
        if (!data || typeof data !== 'object' || !data.objects) throw new Error('Map outline provider returned an unsupported geography document.');
        if (active) setMapGeometry(data);
      })
      .catch((mapError) => {
        if (active && mapError?.name !== 'AbortError') setMapGeometryError(mapError?.message || 'Map outlines are unavailable.');
      });
    return () => { active = false; controller.abort(); };
  }, [mapRetry]);

  useEffect(() => {
    let active = true;
    void loadPage({ showLoading: true });
    const timer = window.setInterval(() => {
      if (active) void loadPage({ append: true });
    }, 30_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [loadPage]);

  useEffect(() => {
    const refreshPersistedMap = (message) => {
      const mapRelevantChannels = new Set([
        'threat_map_refresh', 'threat_alert', 'unidirectional_alert',
        'ai_ml_assessment', 'ai_ml_assessment_batch', 'incident_update',
      ]);
      if (!mapRelevantChannels.has(message?.channel) || reloadTimer.current !== null) return;
      // The socket is an invalidation signal; the persisted API remains the
      // source of truth and supplies the stable event ID/evidence references.
      reloadTimer.current = window.setTimeout(() => {
        reloadTimer.current = null;
        void loadPageRef.current?.({ append: true });
      }, 250);
    };
    const socket = createAlertsSocket(refreshPersistedMap, setSocketStatus);
    return () => {
      if (reloadTimer.current !== null) {
        window.clearTimeout(reloadTimer.current);
        reloadTimer.current = null;
      }
      if (typeof socket.safeClose === 'function') socket.safeClose(); else socket.close();
    };
  }, []);

  const counters = useMemo(() => events.reduce((acc, event) => {
    for (const location of event.locations || []) {
      const country = location.country || 'Country unavailable';
      acc[country] = (acc[country] || 0) + 1;
    }
    return acc;
  }, {}), [events]);
  const mapPoints = useMemo(() => events.flatMap((event) => (event.locations || []).map((location) => ({
    ...event,
    ...location,
    markerId: `${event.id}:${location.location_role}:${location.location_ip}`,
  }))), [events]);
  const pointClusters = useMemo(() => clusterThreatMapPoints(mapPoints, Math.max(0.25, 4 / zoom)), [mapPoints, zoom]);
  const connectionLines = useMemo(() => events.flatMap((event) => {
    const source = event.locations?.find((location) => location.location_role === 'SOURCE');
    const destination = event.locations?.find((location) => location.location_role === 'DESTINATION');
    if (!source || !destination || source.location_ip === destination.location_ip) return [];
    return [{ id: `${event.id}:connection`, eventId: event.id, source, destination, severity: event.severity }];
  }), [events]);
  const selectedEvent = events.find((event) => event.id === selectedEventId) || events[0] || null;
  const counts = mapResponse?.counts || {};
  const statusMessage = mapDataStatusMessage(mapResponse?.status, counts);
  const unknownEvents = events.filter((event) => event.location_status !== 'VERIFIED');
  const liveEvents = events.filter((event) => event.source_provenance === 'LIVE_CAPTURE');
  const unknownReasons = useMemo(() => unknownEvents.reduce((acc, event) => {
    const reason = event.location_reason || 'LOCATION_NOT_VERIFIED';
    acc[reason] = (acc[reason] || 0) + 1;
    return acc;
  }, {}), [unknownEvents]);

  return (
    <AppShell>
      <div className="space-y-5">
        <section className="glass-card p-5 border border-cyan/15">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-xs uppercase tracking-[0.25em] text-white/40">Threat Map</p>
              <h1 className="font-display text-3xl text-cyan mt-2">Operational threat observations</h1>
              <p className="text-white/65 mt-2 max-w-3xl">Persisted detections, confirmed intelligence matches, and incidents appear with their original provenance. Map markers require verified coordinates for globally routable endpoints; events with unknown locations remain in the history.</p>
            </div>
            <div className="flex items-center gap-2 rounded-full border border-white/10 bg-black/25 px-3 py-2 text-xs text-white/65" aria-live="polite">
              <span className={`h-2 w-2 rounded-full ${socketStatus === 'CONNECTED' ? 'bg-emerald-400' : socketStatus === 'AUTHENTICATION_REQUIRED' ? 'bg-rose-400' : 'bg-amber-400'}`} />
              Alerts {socketStatus.toLowerCase().replaceAll('_', ' ')}
            </div>
          </div>
          <div className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-4 text-xs">
            <div className="rounded-xl border border-white/10 bg-black/20 p-3"><span className="text-white/45">Loaded persisted events</span><p className="mt-1 text-lg text-white">{events.length}</p></div>
            <div className="rounded-xl border border-white/10 bg-black/20 p-3"><span className="text-white/45">Verified locations</span><p className="mt-1 text-lg text-cyan">{mapPoints.length}</p></div>
            <div className="rounded-xl border border-white/10 bg-black/20 p-3"><span className="text-white/45">Unknown locations</span><p className="mt-1 text-lg text-amber-200">{unknownEvents.length}</p></div>
            <div className="rounded-xl border border-white/10 bg-black/20 p-3"><span className="text-white/45">LIVE_CAPTURE events loaded</span><p className="mt-1 text-lg text-emerald-300">{liveEvents.length}</p></div>
          </div>
        </section>

        <section className="glass-card border border-white/10 p-4" aria-label="Threat map filters">
          <div className="flex items-center gap-2 text-cyan mb-3"><Filter size={16} /> Filter persisted operational events</div>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
            <label className="text-xs text-white/60">Severity
              <select value={severity} onChange={(event) => setSeverity(event.target.value)} className="mt-1 block w-full rounded-xl border border-white/15 bg-[#081326] px-3 py-2 text-sm text-white">
                <option value="">All severities</option>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
            <label className="text-xs text-white/60">Threat category
              <input value={threatClass} onChange={(event) => setThreatClass(event.target.value)} placeholder="All categories" className="mt-1 block w-full rounded-xl border border-white/15 bg-[#081326] px-3 py-2 text-sm text-white placeholder:text-white/35" />
            </label>
            <label className="text-xs text-white/60">Detection source
              <select value={engine} onChange={(event) => setEngine(event.target.value)} className="mt-1 block w-full rounded-xl border border-white/15 bg-[#081326] px-3 py-2 text-sm text-white">
                <option value="">All engines</option>{['FEATURE3', 'FEATURE4', 'FEATURE5', 'FEATURE6', 'FEATURE7', 'FEATURE8', 'FEATURE9', 'FEATURE10', 'FEATURE11', 'SIH_EVENT'].map((value) => <option key={value} value={value}>{value === 'SIH_EVENT' ? 'Legacy security event' : value}</option>)}
              </select>
            </label>
            <label className="text-xs text-white/60">Observation provenance
              <select value={sourceType} onChange={(event) => setSourceType(event.target.value)} className="mt-1 block w-full rounded-xl border border-white/15 bg-[#081326] px-3 py-2 text-sm text-white">
                <option value="">All observed sources</option><option value="LIVE_CAPTURE">LIVE_CAPTURE</option><option value="OFFLINE_REPLAY">OFFLINE_REPLAY</option><option value="HISTORICAL">HISTORICAL</option><option value="MIXED">MIXED incident evidence</option><option value="UNKNOWN">UNKNOWN</option>
              </select>
            </label>
            <label className="text-xs text-white/60"><span className="inline-flex items-center gap-1"><CalendarDays size={13} /> Recorded since</span>
              <select value={timeRange} onChange={(event) => setTimeRange(event.target.value)} className="mt-1 block w-full rounded-xl border border-white/15 bg-[#081326] px-3 py-2 text-sm text-white">
                <option value="all">All available history</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
              </select>
            </label>
            <div className="flex items-end">
              <button type="button" onClick={() => void loadPage({ showLoading: true })} disabled={loading} className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-cyan/30 bg-cyan/10 px-3 py-2 text-sm text-cyan hover:bg-cyan/15 disabled:opacity-50">
                <RefreshCw size={15} className={loading ? 'animate-spin' : ''} /> Refresh events
              </button>
            </div>
          </div>
        </section>

        <div className="grid gap-4 xl:grid-cols-3">
          <motion.section initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-2 border border-white/10">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
              <div><p className="text-xs uppercase tracking-[0.25em] text-white/40">Verified endpoint locations</p><h2 className="font-display text-xl text-lime mt-1">Provider coordinates only</h2></div>
              <div className="flex items-center gap-3 text-white/60 text-sm">
                <span className="inline-flex items-center gap-1"><Globe2 size={16} /> {mapPoints.length} points · {pointClusters.length} clusters</span>
                <button type="button" aria-label="Zoom out" onClick={() => setZoom((value) => Math.max(1, value / 1.25))} className="rounded border border-white/15 p-1.5 hover:text-cyan"><ZoomOut size={15} /></button>
                <button type="button" aria-label="Zoom in" onClick={() => setZoom((value) => Math.min(8, value * 1.25))} className="rounded border border-white/15 p-1.5 hover:text-cyan"><ZoomIn size={15} /></button>
              </div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-black/25 p-3 overflow-hidden min-h-[300px]">
              {mapGeometry ? (
                <ComposableMap projectionConfig={{ scale: 150 }} className="w-full h-[420px]" aria-label="Map of verified threat event locations">
                  <ZoomableGroup zoom={zoom} minZoom={1} maxZoom={8}>
                    <Geographies geography={mapGeometry}>
                      {({ geographies }) => geographies.map((geo) => <Geography key={geo.rsmKey} geography={geo} fill="#0b1224" stroke="#183153" strokeWidth={0.5} />)}
                    </Geographies>
                    {connectionLines.map((line) => <Line key={line.id} from={[line.source.longitude, line.source.latitude]} to={[line.destination.longitude, line.destination.latitude]} stroke={colors[line.severity] || '#60a5fa'} strokeWidth={1.2} strokeOpacity={0.42} />)}
                    {pointClusters.map((point) => {
                      const color = colors[point.severity] || '#60a5fa';
                      const selected = selectedEventId === point.id;
                      return (
                        <Marker key={point.cluster_id} coordinates={[point.longitude, point.latitude]} onClick={() => setSelectedEventId(point.id)}>
                          <g role="button" tabIndex={0} aria-label={`${point.cluster_size} mapped event point(s), ${point.location_role}, ${point.location_ip}`} onKeyDown={(keyEvent) => { if (keyEvent.key === 'Enter' || keyEvent.key === ' ') setSelectedEventId(point.id); }}>
                            {point.location_role === 'DESTINATION'
                              ? <rect x={-7} y={-7} width={14} height={14} transform="rotate(45)" fill={color} fillOpacity={0.85} stroke={selected ? '#fff' : color} strokeWidth={selected ? 3 : 1} />
                              : <circle r={point.cluster_size > 1 ? 10 : 7} fill={color} fillOpacity={0.85} stroke={selected ? '#fff' : color} strokeWidth={selected ? 3 : 1} />}
                            {point.cluster_size > 1 && <text textAnchor="middle" y={3} fill="#071426" fontSize={8} fontWeight={700}>{point.cluster_size}</text>}
                            <title>{`${point.cluster_size} event point(s) · ${point.threat_class} · ${point.severity} · ${point.location_role} · ${locationLabel(point)} · ${dateLabel(point.timestamp)}`}</title>
                          </g>
                        </Marker>
                      );
                    })}
                  </ZoomableGroup>
                </ComposableMap>
              ) : (
                <div className="flex min-h-[280px] flex-col items-center justify-center text-center">
                  <Globe2 size={42} className="text-cyan/60" />
                  <p className="mt-3 text-white/70">{mapGeometryError ? 'Map outlines are unavailable.' : 'Loading world map outlines…'}</p>
                  {mapGeometryError && <p className="mt-1 max-w-xl text-xs text-amber-200/75">{mapGeometryError} Persisted event records remain available in the list.</p>}
                  {mapGeometryError && <button type="button" onClick={() => { setMapGeometry(null); setMapRetry((value) => value + 1); }} className="mt-3 rounded-lg border border-cyan/30 px-3 py-1.5 text-xs text-cyan">Retry map outlines</button>}
                </div>
              )}
            </div>
            <div className="mt-3 flex flex-wrap gap-2 text-xs text-white/55">
              {Object.entries(colors).map(([name, color]) => <span key={name} className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: color }} />{name}</span>)}
              <span className="inline-flex items-center gap-1.5"><MapPin size={13} className="text-cyan" /> Circle: source · diamond: destination · lines connect verified endpoints</span>
            </div>
            <div role="status" aria-live="polite" className={`mt-3 rounded-xl border p-3 text-sm ${mapResponse?.status === 'AVAILABLE' || mapResponse?.status === 'PARTIAL' ? 'border-cyan/20 bg-cyan/5 text-white/65' : 'border-amber-400/20 bg-amber-400/5 text-amber-100/80'}`}>
              {loading ? 'Loading persisted threat events…' : error ? `API error: ${error}` : statusMessage}
              {mapResponse?.geolocation_provider_reason && <p className="mt-1 text-xs text-white/50">Geolocation: {mapResponse.geolocation_provider_reason}</p>}
              {mapResponse?.geolocation_provider && <p className="mt-1 text-xs text-white/45">Provider status: {mapResponse.geolocation_provider.status} · Local database: {mapResponse.geolocation_provider.local_database_status} · IPinfo: {mapResponse.geolocation_provider.ipinfo_configured ? 'configured' : 'not configured'}</p>}
              <p className="mt-1 text-xs text-white/45">Last successful update: {lastUpdatedAt ? dateLabel(lastUpdatedAt) : 'Not yet refreshed'}</p>
              {mapGeometryError && <p className="mt-1 text-xs text-white/50">World outline provider error: {mapGeometryError}</p>}
            </div>
          </motion.section>

          <motion.section initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
            <div className="flex items-center gap-2 text-cyan mb-3"><Radio size={18} /> Verified location counts</div>
            <div className="space-y-2">
              {Object.entries(counters).map(([country, count]) => <div key={country} className="rounded-xl border border-white/10 bg-black/25 p-3 flex items-center justify-between gap-2"><span className="text-white">{country}</span><span className="text-cyan font-semibold">{count}</span></div>)}
              {!Object.keys(counters).length && <p className="text-sm text-white/55">No provider-verified locations match these filters. Events without coordinates stay listed below.</p>}
            </div>

            <div className="mt-4 terminal-box max-h-80 overflow-y-auto" aria-label="Threat map event history">
              {events.map((event) => (
                <button type="button" key={event.id} onClick={() => setSelectedEventId(event.id)} className={`mb-2 w-full rounded-lg p-2 text-left transition ${selectedEventId === event.id ? 'bg-cyan/10' : 'hover:bg-white/5'}`}>
                  <p className="text-xs uppercase tracking-[0.2em]" style={{ color: colors[event.severity] || '#7dd3fc' }}>[{event.severity}] {event.location_status === 'VERIFIED' ? locationLabel(event.locations[0] || {}) : `Location unknown · ${event.location_reason || 'not verified'}`}</p>
                  <p className="text-lime-200">{event.description || event.threat_class}</p>
                  <p className="text-xs text-white/45">{event.locations.length} verified endpoint(s) · {event.source_module === 'SIH_EVENT' || !event.source_module && !event.detection_engine ? 'Legacy security event' : event.source_module || event.detection_engine} · {sourceLabel(event.source_provenance)}</p>
                  <p className="text-xs text-white/40">{dateLabel(event.timestamp)}</p>
                </button>
              ))}
              {!events.length && !loading && <p className="text-sm text-white/55">{error ? 'Threat map events could not be loaded.' : 'No persisted operational events match these filters.'}</p>}
              {!!events.length && nextOffset !== null && <button type="button" onClick={() => void loadPage({ offset: nextOffset, append: true })} disabled={loadingOlder} className="w-full rounded-lg border border-cyan/25 px-3 py-2 text-xs text-cyan disabled:opacity-50">{loadingOlder ? 'Loading…' : 'Load older events'}</button>}
            </div>
          </motion.section>
        </div>

        {selectedEvent && (
          <section className="glass-card p-4 border border-cyan/20" aria-label="Selected threat map event details">
            <div className="flex items-start justify-between gap-3">
              <div><p className="text-xs uppercase tracking-[0.2em] text-white/45">Selected event · {selectedEvent.source_provenance}</p><h2 className="mt-1 font-display text-xl text-white">{selectedEvent.threat_class} <span className="text-sm text-white/55">({selectedEvent.severity})</span></h2></div>
              <ShieldAlert size={20} style={{ color: colors[selectedEvent.severity] || '#7dd3fc' }} />
            </div>
            <p className="mt-3 text-sm text-white/70">{selectedEvent.description}</p>
            <div className="mt-3 grid gap-2 text-xs text-white/55 sm:grid-cols-2 xl:grid-cols-4">
              <span>Original event ID: {selectedEvent.event_id || 'Unavailable'}</span><span>Detection engine: {selectedEvent.source_module || selectedEvent.detection_engine || 'Unavailable'}</span>
              <span>Flow ID: {selectedEvent.flow_id || 'Unavailable'}</span><span>Confidence: {selectedEvent.confidence ?? 'Not supplied'}</span>
              <span>Source IP(s): {(selectedEvent.source_ips?.length ? selectedEvent.source_ips : [selectedEvent.source_ip]).filter(Boolean).join(', ') || 'Unavailable'}</span>
              <span>Destination IP(s): {(selectedEvent.destination_ips?.length ? selectedEvent.destination_ips : [selectedEvent.destination_ip]).filter(Boolean).join(', ') || 'Unavailable'}</span>
              <span>Observed: {dateLabel(selectedEvent.timestamp)}</span><span>Capture/session: {selectedEvent.capture_id || 'Not recorded'}</span>
              <span>Source run: {selectedEvent.source_run_id || 'Not recorded'}</span><span>Location status: {selectedEvent.location_status} · {selectedEvent.location_reason || 'verified coordinates available'}</span>
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              {['SOURCE', 'DESTINATION', 'IOC_MATCH'].map((role) => {
                const locations = (selectedEvent.locations || []).filter((location) => location.location_role === role);
                return <div key={role} className="rounded-xl border border-white/10 bg-black/20 p-3 text-xs text-white/60"><p className="text-cyan">{role.replace('_', ' ')} location</p>{locations.length ? locations.map((location) => <p key={`${role}:${location.location_ip}`} className="mt-1">{location.location_ip} · {locationLabel(location)} · {location.precision} / {location.accuracy}{location.accuracy_radius_km != null ? ` · ±${location.accuracy_radius_km} km` : ''} · {location.geolocation_source}</p>) : <p className="mt-1">{selectedEvent[role === 'SOURCE' ? 'source_ip' : role === 'DESTINATION' ? 'destination_ip' : 'ioc_ip'] || 'No verified endpoint location'}</p>}</div>;
              })}
            </div>
            {selectedEvent.evidence_references?.length > 0 && <details className="mt-3"><summary className="cursor-pointer text-sm text-cyan">Original evidence references</summary><pre className="mt-2 max-h-52 overflow-auto rounded-lg bg-black/35 p-3 text-xs text-white/70">{JSON.stringify(selectedEvent.evidence_references, null, 2)}</pre></details>}
            {selectedEvent.evidence && Object.keys(selectedEvent.evidence).length > 0 && <details className="mt-3"><summary className="cursor-pointer text-sm text-cyan">Supporting evidence</summary><pre className="mt-2 max-h-64 overflow-auto rounded-lg bg-black/35 p-3 text-xs text-white/70">{JSON.stringify(selectedEvent.evidence, null, 2)}</pre></details>}
          </section>
        )}

        {!!unknownEvents.length && <p className="text-xs text-amber-100/65">Unknown locations in loaded history: {Object.entries(unknownReasons).map(([reason, count]) => `${reason} (${count})`).join(' · ')}</p>}
        <p className="text-xs text-white/35">{counts.excluded_synthetic_events || 0} synthetic or simulator records were excluded from this API scan. Demonstration data is not a map source.</p>
      </div>
    </AppShell>
  );
}
