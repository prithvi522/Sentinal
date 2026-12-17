import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { Link } from 'react-router-dom';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardMetric, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { formatBytes, formatCount, valueOrUnavailable } from '../lib/roleDashboard';
import { shouldRefreshAdminDashboard } from '../lib/adminDashboardEvents';

const SOURCES = {
  health: '/unidirectional/captures/health',
  live: '/unidirectional/live/status',
  interfaces: '/unidirectional/live/interfaces',
  traffic: '/unidirectional/overview',
  ddos: '/unidirectional/ddos/status',
  recon: '/unidirectional/recon/status',
  botnet: '/unidirectional/botnet/status',
  dns: '/unidirectional/dns/status',
  encrypted: '/unidirectional/encrypted/status',
  exfiltration: '/unidirectional/exfiltration/status',
  aiMl: '/unidirectional/ai-ml/status',
  threatIntel: '/unidirectional/threat-intelligence/status',
  incidents: '/unidirectional/incidents/dashboard',
  performance: '/unidirectional/performance/status',
  safety: '/unidirectional/safety/overview',
};

const engines = [
  ['Feature 3 · DDoS', 'ddos'], ['Feature 4 · Reconnaissance', 'recon'], ['Feature 5 · Botnet C2', 'botnet'],
  ['Feature 6 · DNS/DGA', 'dns'], ['Feature 7 · Encrypted Traffic', 'encrypted'], ['Feature 8 · Exfiltration', 'exfiltration'],
];
const panel = 'rounded-xl border border-white/10 bg-black/20 p-3';
const showState = (source) => {
  if (!source?.available) return 'UNAVAILABLE';
  const data = source.data || {};
  return valueOrUnavailable(data.readiness || data.configuration_state || data.state || data.status || 'AVAILABLE');
};

export default function AdminDashboard() {
  const [sources, setSources] = useState({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState('');

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true);
    const results = await Promise.all(Object.entries(SOURCES).map(async ([key, path]) => {
      try { const { data } = await api.get(path); return [key, { available: true, data }]; }
      catch (requestError) { return [key, { available: false, error: requestError?.response?.status || requestError?.message || 'unavailable' }]; }
    }));
    const next = Object.fromEntries(results);
    setSources(next);
    setLastUpdated(new Date());
    setError(Object.values(next).every((item) => !item.available) ? 'Dashboard data sources are unavailable.' : '');
    setLoading(false);
    if (!quiet) setRefreshing(false);
  }, []);

  useEffect(() => {
    void refresh(true);
    const timer = window.setInterval(() => void refresh(true), 20000);
    const socket = createAlertsSocket((event) => {
      // module_status_update is emitted for each audited API request, including
      // the dashboard's own reads. Refreshing on it recursively floods the API.
      if (shouldRefreshAdminDashboard(event?.channel)) {
        void refresh(true);
      }
    });
    return () => { window.clearInterval(timer); socket.safeClose(); };
  }, [refresh]);

  const live = sources.live?.data;
  const captureMetrics = live?.metrics || {};
  const traffic = sources.traffic?.data || {};
  const pipeline = traffic.pipeline || {};
  const health = sources.health?.data || {};
  const incidents = sources.incidents?.data || {};
  const safety = sources.safety?.data || {};
  const approved = sources.interfaces?.data?.interfaces || [];
  const availableInterfaces = sources.interfaces?.data?.interface_details || [];
  const activeWorkers = pipeline.workers ?? safety.runtime?.active_worker_count ?? null;
  const detectorReady = engines.filter(([, key]) => sources[key]?.available).length;

  return <AppShell>
    <div className="space-y-5">
      <header className="rounded-2xl border border-amber-300/20 bg-gradient-to-br from-amber-300/10 via-[#141522] to-transparent p-5 md:p-7">
        <p className="text-[10px] uppercase tracking-[.28em] text-amber-100/65">SentinelAI OS · Administrator Portal</p>
        <h1 className="mt-2 font-display text-3xl text-amber-100 md:text-4xl">System Control Center</h1>
        <p className="mt-2 max-w-3xl text-sm text-white/60">System health, passive capture operations, detector readiness, and administrative workspaces. Values are read from the existing service APIs.</p>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <span className="rounded-full border border-white/10 px-3 py-1 text-xs text-white/65">{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : 'Awaiting API status'}</span>
          <button type="button" onClick={() => void refresh()} disabled={refreshing} className="inline-flex items-center gap-2 rounded-lg border border-amber-200/30 px-3 py-2 text-xs text-amber-100 disabled:opacity-50"><RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} /> Refresh status</button>
        </div>
      </header>

      {loading && <p role="status" className="text-sm text-white/55">Loading current service status…</p>}
      {error && <p role="alert" className="rounded-xl border border-amber-300/20 bg-amber-300/5 p-3 text-sm text-amber-100">{error}</p>}

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="System overview">
        <DashboardMetric label="Backend / ingestion" value={sources.health?.available ? valueOrUnavailable(health.status).toString().toUpperCase() : 'UNAVAILABLE'} detail={health.reason || 'Feature 1 health check'} tone="amber" />
        <DashboardMetric label="Database connectivity" value={valueOrUnavailable(health.database).toString().toUpperCase()} detail={health.database_reason || 'Connection test from the ingestion health endpoint'} />
        <DashboardMetric label="Capture provider" value={sources.live?.available ? valueOrUnavailable(live?.provider?.provider_name || live?.provider?.name || live?.provider?.status).toString().toUpperCase() : 'UNAVAILABLE'} detail={live?.provider?.version || live?.provider?.reason || live?.provider?.error || 'Provider details are unavailable'} tone="amber" />
        <DashboardMetric label="Capture state" value={valueOrUnavailable(live?.ui_state || live?.status).toString().toUpperCase()} detail={live?.error || live?.last_error || live?.interface_name || 'No active capture details reported'} />
        <DashboardMetric label="Active workers" value={formatCount(activeWorkers)} detail="Flow pipeline count or verified safety runtime snapshot" />
        <DashboardMetric label="Queue depth" value={formatCount(pipeline.queue_depth ?? captureMetrics.queue_depth)} detail={`Live queue drops: ${formatCount(traffic.source_metrics?.live_sensor?.queue_drops ?? captureMetrics.queue_drops)}`} />
        <DashboardMetric label="Feature 2 processed flows" value={formatCount(pipeline.flows_processed_total)} detail={`Last successful ingestion: ${valueOrUnavailable(traffic.last_successful_ingestion_at)}`} />
        <DashboardMetric label="Detector status endpoints" value={`${detectorReady}/${engines.length} available`} detail="Availability count only; each configuration state is shown below" tone="amber" />
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        <DashboardPanel title="Live Capture Management" subtitle="Feature 1 provider status and counters. Capture starts only from the explicit capture controls.">
          <div className="grid gap-3 sm:grid-cols-2">
            <DashboardMetric label="Packets received" value={formatCount(captureMetrics.packets_received)} detail={`Processed ${formatCount(captureMetrics.packets_processed)} · validated ${formatCount(captureMetrics.packets_validated)}`} />
            <DashboardMetric label="Bytes received" value={formatBytes(captureMetrics.bytes_received)} detail={`Duration ${captureMetrics.duration_seconds == null ? 'UNAVAILABLE' : `${captureMetrics.duration_seconds}s`} · drops ${formatCount(captureMetrics.dropped_packets)}`} />
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <DashboardLink to="/admin/network-management" tone="amber">Open capture controls</DashboardLink>
            <DashboardLink to="/unidirectional-defense/network-features" tone="amber">Protected CIDRs & Feature 2</DashboardLink>
            <DashboardLink to="/unidirectional-defense/traffic-ingestion" tone="amber">Capture history</DashboardLink>
          </div>
          <div className="mt-4">
            <p className="mb-2 text-xs uppercase tracking-wider text-white/45">Approved interfaces</p>
            {sources.interfaces?.available ? (approved.length ? <div className="flex flex-wrap gap-2">{approved.map((item) => <span key={typeof item === 'string' ? item : item.identifier} className="rounded-full border border-amber-200/20 px-3 py-1 text-xs text-amber-100">{typeof item === 'string' ? item : item.name || item.identifier}</span>)}</div> : <p className="text-sm text-white/55">No approved interfaces are reported.</p>) : <p className="text-sm text-amber-100/70">UNAVAILABLE</p>}
            {sources.interfaces?.available && availableInterfaces.length > 0 && <p className="mt-2 text-xs text-white/35">Discovered adapter records: {availableInterfaces.length}. Approval and eligibility are managed in the capture workspace.</p>}
          </div>
        </DashboardPanel>

        <DashboardPanel title="Detection Engine Readiness" subtitle="Each state comes from the detector's authenticated status endpoint.">
          <div className="grid gap-2 sm:grid-cols-2">
            {engines.map(([label, key]) => <div key={key} className={panel}>
              <p className="text-xs text-white/50">{label}</p>
              <p className="mt-1 font-semibold text-amber-100">{showState(sources[key])}</p>
              {!sources[key]?.available && <p className="mt-1 text-[11px] text-white/40">Status endpoint unavailable</p>}
            </div>)}
            <div className={panel}><p className="text-xs text-white/50">Feature 9 · AI/ML</p><p className="mt-1 font-semibold text-amber-100">{showState(sources.aiMl)}</p><p className="mt-1 text-[11px] text-white/40">Promoted models: {formatCount(sources.aiMl?.data?.active_model_count)}</p></div>
            <div className={panel}><p className="text-xs text-white/50">Feature 10 · Threat Intelligence</p><p className="mt-1 font-semibold text-amber-100">{showState(sources.threatIntel)}</p><p className="mt-1 text-[11px] text-white/40">Approved feeds: {formatCount(sources.threatIntel?.data?.enabled_feed_count)}</p></div>
          </div>
          <div className="mt-3 flex flex-wrap gap-2"><DashboardLink to="/admin/detection-management" tone="amber">Manage detector configuration</DashboardLink><DashboardLink to="/admin/ai-ml-management" tone="amber">Open AI/ML management</DashboardLink><DashboardLink to="/admin/threat-intelligence" tone="amber">Open intelligence management</DashboardLink></div>
        </DashboardPanel>

        <DashboardPanel title="Incident Processing" subtitle="Feature 11 database-backed incident summary.">
          {sources.incidents?.available ? <>
            <div className="grid gap-3 sm:grid-cols-3"><DashboardMetric label="Open incidents" value={formatCount(incidents.open_incidents)} /><DashboardMetric label="Investigating" value={formatCount(incidents.investigating_incidents)} /><DashboardMetric label="Unassigned" value={formatCount(incidents.unassigned_incidents)} /></div>
            {incidents.recently_updated?.length ? <div className="mt-3 space-y-2">{incidents.recently_updated.slice(0, 4).map((item) => <p key={item.incident_id} className={`${panel} text-sm text-white/75`}><span className="text-amber-100">{item.severity || 'UNAVAILABLE'}</span> · {item.title || item.incident_id} <span className="text-white/40">· {item.status}</span></p>)}</div> : <p className="mt-3 text-sm text-white/50">NO_INCIDENTS_AVAILABLE</p>}
          </> : <p className="text-sm text-white/50">Incident summary unavailable.</p>}
          <div className="mt-3"><DashboardLink to="/admin/incident-management" tone="amber">Manage incidents</DashboardLink></div>
        </DashboardPanel>

        <DashboardPanel title="Performance & One-Way Safety" subtitle="Latest persisted results. No benchmark or safety check is started automatically.">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className={panel}><p className="text-xs text-white/45">Feature 12 benchmark</p><p className="mt-1 text-sm font-semibold text-amber-100">{showState(sources.performance)}</p><p className="mt-1 text-xs text-white/45">Runs: {formatCount(sources.performance?.data?.history?.run_count)} · Active run: {valueOrUnavailable(sources.performance?.data?.active_run?.state)}</p></div>
            <div className={panel}><p className="text-xs text-white/45">Feature 13 safety</p><p className="mt-1 text-sm font-semibold text-amber-100">{showState(sources.safety)}</p><p className="mt-1 text-xs text-white/45">Last software result: {valueOrUnavailable(safety.latest_run?.software_assessment || safety.software_assessment)} · hardware: {valueOrUnavailable(safety.latest_run?.hardware_status || safety.hardware_status)}</p></div>
          </div>
          <div className="mt-3 flex flex-wrap gap-2"><DashboardLink to="/admin/performance" tone="amber">Performance workspace</DashboardLink><DashboardLink to="/admin/safety-verification" tone="amber">Safety verification</DashboardLink></div>
        </DashboardPanel>
      </div>
      <p className="text-xs text-white/35">This overview reports API data availability and saved state. It does not infer provider health, detection accuracy, or hardware isolation.</p>
    </div>
  </AppShell>;
}
