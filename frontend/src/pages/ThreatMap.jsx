import { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps';
import { Globe2, Radio, ShieldAlert } from 'lucide-react';
import AppShell from '../components/AppShell';
import { createAlertsSocket } from '../lib/socket';

const geoUrl = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';
const colors = { CRITICAL: '#fb7185', HIGH: '#fb923c', MEDIUM: '#fbbf24', LOW: '#34d399' };

function hasVerifiedLocation(payload) {
  return payload?.origin === 'sih26145'
    && payload?.simulated !== true
    && payload?.geolocation_source
    && Number.isFinite(payload?.lat)
    && Number.isFinite(payload?.lon);
}

export default function ThreatMap() {
  const [events, setEvents] = useState([]);

  useEffect(() => {
    const socket = createAlertsSocket((evt) => {
      if (evt?.channel === 'threat_map_update' && hasVerifiedLocation(evt.payload)) {
        setEvents((prev) => [evt.payload, ...prev].slice(0, 100));
      }
    });

    return () => {
      if (typeof socket.safeClose === 'function') socket.safeClose(); else socket.close();
    };
  }, []);

  const counters = useMemo(() => events.reduce((acc, item) => {
    const country = item.country || 'Unspecified';
    acc[country] = (acc[country] || 0) + 1;
    return acc;
  }, {}), [events]);

  return (
    <AppShell>
      <div className="space-y-5">
        <div className="glass-card p-5 border border-cyan/15">
          <p className="text-xs uppercase tracking-[0.25em] text-white/40">Threat Heatmap</p>
          <h1 className="font-display text-3xl text-cyan mt-2">Verified geolocated observations</h1>
          <p className="text-white/65 mt-2">Markers require a non-simulated SIH event with source-provided coordinates and geolocation provenance.</p>
        </div>

        <div className="grid gap-4 xl:grid-cols-3">
          <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-2 border border-white/10">
            <div className="flex items-center justify-between gap-3 mb-3">
              <div>
                <p className="text-xs uppercase tracking-[0.25em] text-white/40">SIH event locations</p>
                <h2 className="font-display text-xl text-lime mt-1">Observed with provider coordinates</h2>
              </div>
              <div className="flex items-center gap-2 text-white/60 text-sm"><Globe2 size={16} /> {events.length} verified events</div>
            </div>

            <div className="rounded-2xl border border-white/10 bg-black/25 p-3 overflow-hidden">
              <ComposableMap projectionConfig={{ scale: 150 }} className="w-full h-[420px]">
                <Geographies geography={geoUrl}>
                  {({ geographies }) => geographies.map((geo) => (
                    <Geography key={geo.rsmKey} geography={geo} fill="#0b1224" stroke="#183153" />
                  ))}
                </Geographies>
                {events.map((item, index) => (
                  <Marker key={`${item.flow_id}-${index}`} coordinates={[item.lon, item.lat]}>
                    <circle r={6} fill={colors[item.severity] || '#60a5fa'} fillOpacity={0.7} stroke="#fff" strokeWidth={1} />
                  </Marker>
                ))}
              </ComposableMap>
            </div>
            {!events.length && <p className="mt-3 text-sm text-white/55">No verified SIH events with geolocation data have been received.</p>}
          </motion.div>

          <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
            <div className="flex items-center gap-2 text-cyan mb-3"><Radio size={18} /> Verified location counts</div>
            <div className="space-y-3">
              {Object.entries(counters).map(([country, count]) => (
                <div key={country} className="rounded-2xl border border-white/10 bg-black/25 p-3 flex items-center justify-between gap-2">
                  <span className="text-white">{country}</span>
                  <span className="text-cyan font-semibold">{count}</span>
                </div>
              ))}
              {!Object.keys(counters).length && <p className="text-sm text-white/55">No verified location counts are available.</p>}
            </div>

            <div className="mt-4 terminal-box max-h-80 overflow-y-auto">
              {events.map((item, index) => (
                <motion.div key={`${item.flow_id}-${index}`} initial={{ opacity: 0, x: 8 }} animate={{ opacity: 1, x: 0 }} className="mb-2">
                  <p className="text-xs uppercase tracking-[0.2em]" style={{ color: colors[item.severity] || '#7dd3fc' }}>[{item.severity}] {item.country || 'Unspecified'}</p>
                  <p className="text-lime-200">{item.description || item.threat_class || 'SIH event'}</p>
                  <p className="text-xs text-white/45">{item.geolocation_source}</p>
                </motion.div>
              ))}
              {!events.length && <p className="text-sm text-white/55">No location events.</p>}
            </div>
          </motion.div>
        </div>

        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {events.slice(0, 4).map((item, index) => (
            <motion.div key={`${item.flow_id}-${index}`} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <p className="text-xs uppercase tracking-[0.2em] text-white/40">{item.country || 'Unspecified'}</p>
                  <h3 className="font-display text-lg text-white mt-1">{item.threat_class || 'SIH event'}</h3>
                </div>
                <ShieldAlert size={18} style={{ color: colors[item.severity] || '#7dd3fc' }} />
              </div>
              <p className="mt-3 text-sm text-white/70">Flow {item.flow_id || 'unavailable'} · {item.timestamp || 'timestamp unavailable'}</p>
              <div className="mt-3 inline-flex rounded-full border px-3 py-1 text-xs uppercase tracking-[0.2em]" style={{ borderColor: `${colors[item.severity] || '#7dd3fc'}66`, color: colors[item.severity] || '#7dd3fc' }}>
                {item.severity || 'UNKNOWN'}
              </div>
            </motion.div>
          ))}
        </div>
      </div>
    </AppShell>
  );
}
