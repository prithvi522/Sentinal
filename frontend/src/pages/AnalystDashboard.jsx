import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardMetric, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { formatBytes, formatCount, loadDetectionEvents, valueOrUnavailable } from '../lib/roleDashboard';

export default function AnalystDashboard() {
  const [live, setLive] = useState(null);
  const [monitoringHealth, setMonitoringHealth] = useState(null);
  const [incidents, setIncidents] = useState(null);
  const [alerts, setAlerts] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState(null);

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true);
    const [liveResult, healthResult, incidentResult, alertResult] = await Promise.allSettled([
      api.get('/unidirectional/live/status'),
      api.get('/unidirectional/captures/health'),
      api.get('/unidirectional/incidents/dashboard'),
      loadDetectionEvents(20),
    ]);
    if (liveResult.status === 'fulfilled') setLive(liveResult.value.data);
    if (healthResult.status === 'fulfilled') setMonitoringHealth(healthResult.value.data);
    if (incidentResult.status === 'fulfilled') setIncidents(incidentResult.value.data);
    if (alertResult.status === 'fulfilled') setAlerts(alertResult.value);
    const failures = [liveResult, healthResult, incidentResult, alertResult].filter((item) => item.status === 'rejected').length;
    setError(failures === 4 ? 'SOC data sources are unavailable.' : '');
    setLastUpdated(new Date());
    setLoading(false);
    if (!quiet) setRefreshing(false);
  }, []);

  useEffect(() => {
    void refresh(true);
    const timer = window.setInterval(() => void refresh(true), 15000);
    const socket = createAlertsSocket((event) => {
      if (['unidirectional_alert', 'threat_alert', 'incident_update', 'monitoring_status'].includes(event?.channel)) void refresh(true);
    });
    return () => { window.clearInterval(timer); socket.safeClose(); };
  }, [refresh]);

  const metrics = live?.metrics || {};
  const events = alerts?.items || [];
  const severityCount = events.filter((item) => ['CRITICAL', 'HIGH'].includes(item.dashboard_severity)).length;
  const trafficPresent = Number(metrics.packets_received || 0) > 0 || Boolean(live?.last_received_packet_timestamp);
  const captureLabel = live?.capture_active ? live?.ui_state || live?.status : trafficPresent ? live?.ui_state || live?.status : 'WAITING_FOR_TRAFFIC';

  return <AppShell>
    <div className="space-y-5">
      <header className="rounded-2xl border border-cyan-300/20 bg-gradient-to-br from-cyan-300/10 via-[#071522] to-transparent p-5 md:p-7">
        <p className="text-[10px] uppercase tracking-[.28em] text-cyan-100/65">SentinelAI OS · Analyst Portal</p>
        <h1 className="mt-2 font-display text-3xl text-cyan-100 md:text-4xl">Security Operations Center</h1>
        <p className="mt-2 max-w-3xl text-sm text-white/60">Observe real capture metadata, review detector evidence, and investigate assigned incidents. Administrative capture and configuration controls are not part of this workspace.</p>
        <div className="mt-4 flex flex-wrap items-center gap-3"><span className="rounded-full border border-white/10 px-3 py-1 text-xs text-white/65">{lastUpdated ? `Refreshed ${lastUpdated.toLocaleTimeString()}` : 'Waiting for service data'}</span><button type="button" onClick={() => void refresh()} disabled={refreshing} className="inline-flex items-center gap-2 rounded-lg border border-cyan-200/30 px-3 py-2 text-xs text-cyan-100 disabled:opacity-50"><RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} /> Refresh SOC</button></div>
      </header>
      {loading && <p role="status" className="text-sm text-white/55">Loading current monitoring data…</p>}
      {error && <p role="alert" className="rounded-xl border border-amber-300/20 bg-amber-300/5 p-3 text-sm text-amber-100">{error}</p>}

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="SOC overview">
        <DashboardMetric label="Capture state" value={valueOrUnavailable(captureLabel).toString().toUpperCase()} detail={live?.error || live?.interface_name || 'Feature 1 passive sensor status'} />
        <DashboardMetric label="Observed packets" value={formatCount(metrics.packets_received)} detail="Current live capture session" />
        <DashboardMetric label="Observed bytes" value={formatBytes(metrics.bytes_received)} detail="Current live capture session" />
        <DashboardMetric label="Active flows" value={formatCount(metrics.active_flows)} detail="Live Feature 2 flow state" />
        <DashboardMetric label="Recent detection records" value={alerts?.availableCount ? formatCount(events.length) : 'UNAVAILABLE'} detail={alerts ? `${alerts.availableCount}/${alerts.sources.length} detector APIs available; each queried for up to 20 records` : 'Detector history is unavailable'} tone="rose" />
        <DashboardMetric label="Critical / high records" value={alerts?.availableCount ? formatCount(severityCount) : 'UNAVAILABLE'} detail="From returned records with an explicit severity" tone="rose" />
        <DashboardMetric label="Open incidents" value={formatCount(incidents?.open_incidents)} detail={incidents?.state || 'Incident API unavailable'} tone="amber" />
        <DashboardMetric label="Investigating incidents" value={formatCount(incidents?.investigating_incidents)} detail="Feature 11 database summary" tone="amber" />
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        <DashboardPanel title="Monitoring Health" subtitle="Provider and storage results come from the Feature 1 health endpoints.">
          <div className="grid gap-3 sm:grid-cols-2"><DashboardMetric label="Ingestion service" value={valueOrUnavailable(monitoringHealth?.status).toString().toUpperCase()} detail={monitoringHealth?.reason || 'Feature 1 service check'} /><DashboardMetric label="Capture provider" value={valueOrUnavailable(live?.provider?.provider_name || live?.provider?.name || live?.provider?.status).toString().toUpperCase()} detail={live?.provider?.reason || live?.provider?.version || 'Provider status not supplied'} /></div>
          <p className="mt-3 rounded-lg border border-white/10 bg-black/20 p-3 text-xs text-white/55">{trafficPresent ? `Last received packet: ${live?.last_received_packet_timestamp || 'UNAVAILABLE'}` : 'WAITING_FOR_TRAFFIC'}</p>
        </DashboardPanel>
        <DashboardPanel title="Recent Detection Events" subtitle={alerts?.allAvailable ? 'Loaded from Feature 3–10 history APIs; simulated sources are excluded.' : 'Some detector history sources could not be queried.'} action={<DashboardLink to="/analyst/security-alerts">Open alerts</DashboardLink>}>
          {events.length ? <div className="space-y-2">{events.slice(0, 6).map((event) => <Link key={event.dashboard_id} to={event.dashboard_path} className="block rounded-xl border border-white/10 bg-black/20 p-3 hover:border-cyan-300/25"><div className="flex flex-wrap justify-between gap-2"><span className="text-sm font-semibold text-white">{event.dashboard_category}</span><span className="text-[10px] text-cyan-100/70">{event.dashboard_severity}</span></div><p className="mt-1 text-xs text-white/50">{event.dashboard_source} · {event.dashboard_time || 'Time unavailable'} · {event.dashboard_capture || 'Capture unavailable'}</p></Link>)}</div> : alerts?.allAvailable ? <p className="text-sm text-white/50">NO_ALERTS_AVAILABLE</p> : <p className="text-sm text-white/50">Alert history is unavailable.</p>}
        </DashboardPanel>
        <DashboardPanel title="Incident Queue" subtitle="Current incident records visible to this analyst account." action={<DashboardLink to="/analyst/incidents">Open incident queue</DashboardLink>}>
          {incidents?.recently_updated?.length ? <div className="space-y-2">{incidents.recently_updated.slice(0, 5).map((item) => <Link key={item.incident_id} to="/analyst/investigation" className="block rounded-xl border border-white/10 bg-black/20 p-3"><p className="text-sm text-white">{item.title || item.incident_id}</p><p className="mt-1 text-xs text-white/50">{item.status} · {item.severity} · Updated {item.updated_at || 'Unavailable'}</p></Link>)}</div> : incidents?.state === 'NO_INCIDENTS_AVAILABLE' ? <p className="text-sm text-white/50">NO_INCIDENTS_AVAILABLE</p> : <p className="text-sm text-white/50">Incident data is unavailable.</p>}
        </DashboardPanel>
        <DashboardPanel title="Analyst Workspaces" subtitle="Read-only traffic and evidence review with the existing Feature 1–13 pages.">
          <div className="grid gap-2 sm:grid-cols-2"><DashboardLink to="/analyst/live-monitoring">Live monitoring</DashboardLink><DashboardLink to="/analyst/network-analysis">Network analysis</DashboardLink><DashboardLink to="/analyst/security-alerts">Security alerts</DashboardLink><DashboardLink to="/analyst/reports">Reports and benchmark history</DashboardLink></div>
        </DashboardPanel>
      </div>
    </div>
  </AppShell>;
}
