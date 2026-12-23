import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import { Activity, AlertTriangle, Database, RefreshCw, Radar, ShieldAlert } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { buildReconConfigurationPayload, ReconConfigurationPayloadError } from '../lib/reconConfiguration';
import { initialReconConfigurationDraft, reconConfigurationDraftReducer } from '../lib/reconConfigurationDraft';
import { Link } from 'react-router-dom';
import { ROUTES } from '../lib/routes';

const PREFIX = '/unidirectional/recon';
const CATEGORIES = [
  'PORT_SCAN_INDICATOR', 'HORIZONTAL_SCAN_INDICATOR', 'VERTICAL_SCAN_INDICATOR',
  'UDP_SCAN_INDICATOR', 'HOST_DISCOVERY_INDICATOR',
];
const fmt = (value, digits = 2) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'Unavailable'
  : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const fmtTime = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';
const stateLabel = (source) => source?.state || 'WAITING_FOR_TRAFFIC';

function Metric({ label, value, detail }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-words text-sm font-semibold text-cyan">{value}</p>
    {detail && <p className="mt-1 break-words text-[10px] text-white/40">{detail}</p>}
  </div>;
}

function Evidence({ alert }) {
  const items = alert?.evidence?.items || [];
  const features = alert?.supporting_features?.[0]?.features || {};
  return <details className="mt-3 rounded border border-white/10 bg-black/20 p-3">
    <summary className="cursor-pointer text-xs text-cyan">Inspect measured evidence and flow references</summary>
    <div className="mt-2 space-y-2 text-xs">
      {items.map((item, index) => <p key={`${item.feature}-${index}`} className="border-t border-white/5 pt-2">
        <span className="text-white/55">{item.feature}</span>: observed <strong className="text-white/85">{fmt(item.observed_value, 4)}</strong>
        {item.threshold !== null && item.threshold !== undefined ? ` · configured threshold ${item.threshold}` : ''}
        {item.time_window ? ` · ${item.time_window}` : ''}
      </p>)}
      <p className="border-t border-white/5 pt-2 text-white/55">Supporting measurements: {JSON.stringify(features)}</p>
      <p className="break-all text-white/45">Flow IDs ({alert.flow_references_total ?? alert.flow_ids?.length ?? 0}): {(alert.flow_ids || []).join(', ') || 'Unavailable'}</p>
      {alert.flow_references_truncated && <p className="text-amber-200">Flow reference list is bounded; additional contributing flows are indicated by the total count.</p>}
    </div>
  </details>;
}

function parseError(error) {
  const status = error?.response?.status;
  const detail = error?.response?.data?.detail;
  if (status === 403) return { status, message: 'HTTP 403: administrator permission is required for reconnaissance configuration.' };
  if (status === 401) return { status, message: 'HTTP 401: sign in again to access reconnaissance detection.' };
  if (Array.isArray(detail)) return {
    status,
    message: detail.map((item) => `${(item.loc || []).filter((part) => part !== 'body').join('.') || 'configuration'}: ${item.msg}`).join('\n'),
    issues: detail.map((item) => ({
      path: (item.loc || []).filter((part) => part !== 'body').join('.') || 'configuration',
      message: item.msg,
    })),
  };
  const message = typeof detail === 'string' ? detail : error?.message || 'Request failed.';
  return { status, message, issues: [{ path: 'configuration', message }] };
}

export default function ReconDetection() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [history, setHistory] = useState([]);
  const [configuration, setConfiguration] = useState(null);
  const [configurationDraft, dispatchConfigurationDraft] = useReducer(
    reconConfigurationDraftReducer,
    initialReconConfigurationDraft,
  );
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [activeSource, setActiveSource] = useState('PCAP_REPLAY');
  const [pageError, setPageError] = useState('');
  const [configurationError, setConfigurationError] = useState([]);
  const [configurationLoadError, setConfigurationLoadError] = useState([]);
  const [configurationNotice, setConfigurationNotice] = useState('');
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(false);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [historyTotal, setHistoryTotal] = useState(0);
  const historyPageSize = 25;

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    setPageError('');
    const tasks = [
      api.get(`${PREFIX}/status`),
      api.get(`${PREFIX}/history`, { params: { limit: historyPageSize, offset: historyOffset } }),
    ];
    if (isAdmin) tasks.push(api.get(`${PREFIX}/configuration`));
    const [statusResult, historyResult, configResult] = await Promise.allSettled(tasks);
    if (statusResult.status === 'fulfilled') setStatus(statusResult.value.data);
    else setPageError(parseError(statusResult.reason).message);
    if (historyResult.status === 'fulfilled') {
      setHistory(historyResult.value.data.items || []);
      setHistoryTotal(historyResult.value.data.total || 0);
    }
    if (isAdmin) {
      if (configResult.status === 'fulfilled') {
        setConfiguration(configResult.value.data);
        setConfigurationAccess('admin');
        setConfigurationLoadError([]);
        dispatchConfigurationDraft({ type: 'server-refresh', envelope: configResult.value.data });
      } else {
        const error = parseError(configResult.reason);
        setConfigurationAccess(error.status === 403 ? 'forbidden' : error.status === 401 ? 'unauthenticated' : 'unavailable');
        setConfigurationLoadError(error.issues || [{ path: 'configuration', message: error.message }]);
      }
    } else {
      setConfigurationAccess('analyst');
    }
    if (!quiet) setLoading(false);
  }, [historyOffset, isAdmin]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { void load({ quiet: true }); }, 10000);
    return () => window.clearInterval(timer);
  }, [load]);

  useEffect(() => {
    const socket = createAlertsSocket((event) => {
      const alert = event?.payload;
      if (event?.channel === 'unidirectional_alert' && alert?.origin === 'sih26145'
        && CATEGORIES.includes(alert?.threat_class) && alert?.simulated !== true) {
        void load({ quiet: true });
      }
    });
    return () => socket.safeClose();
  }, [load]);

  const source = status?.sources?.[activeSource];
  const sourceStats = source?.source_statistics || [];
  const windows = source?.latest_observations || [];
  const alertsByCategory = useMemo(() => CATEGORIES.reduce((result, category) => {
    result[category] = history.filter((alert) => alert.threat_class === category).length;
    return result;
  }, {}), [history]);
  const saveConfiguration = async (event) => {
    event.preventDefault();
    setConfigurationError([]);
    setConfigurationNotice('');
    let payload;
    try {
      if (!configurationDraft.configurationText.trim()) {
        throw new ReconConfigurationPayloadError('configuration', 'Enter the detector configuration JSON.');
      }
      const editorPayload = JSON.parse(configurationDraft.configurationText);
      const normalized = buildReconConfigurationPayload(editorPayload, configurationDraft.metricsPublishIntervalPackets);
      payload = normalized.payload;
      setConfigurationNotice(normalized.notices.join(' '));
    } catch (error) {
      const issue = error instanceof ReconConfigurationPayloadError
        ? { path: error.path, message: error.message }
        : { path: 'configuration', message: `Configuration JSON is invalid: ${error.message}` };
      setConfigurationError([issue]);
      return;
    }
    setSaving(true);
    try {
      const response = await api.put(`${PREFIX}/configuration`, payload);
      const saved = response.data;
      if (saved?.configuration_valid !== true || !saved.configuration) {
        throw new Error('The server did not return a confirmed saved configuration; the draft was kept.');
      }
      setConfiguration({ ...saved, state: 'CONFIGURED', configured: true, errors: [] });
      dispatchConfigurationDraft({ type: 'save-confirmed', envelope: saved });
      setConfigurationError([]);
      setConfigurationNotice(`Saved configuration version ${saved.configuration_version ?? 'confirmed'}.`);
      await load({ quiet: true });
    } catch (error) {
      const parsed = parseError(error);
      setConfigurationError(parsed.issues || [{ path: 'configuration', message: parsed.message }]);
    } finally {
      setSaving(false);
    }
  };
  const resetConfigurationDraft = () => {
    dispatchConfigurationDraft({ type: 'reset-draft', envelope: configuration });
    setConfigurationError([]);
    setConfigurationNotice('Draft reset to the latest configuration returned by the backend.');
  };

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 p-4 text-white sm:p-6">
      <header className="glass-card flex flex-wrap items-start justify-between gap-4 border border-white/10 p-5">
        <div><p className="text-[10px] uppercase tracking-[.22em] text-cyan/70">Feature 4</p>
          <h1 className="mt-1 flex items-center gap-2 font-display text-2xl text-white"><Radar className="text-cyan" /> Reconnaissance Detection Engine</h1>
          <p className="mt-2 max-w-4xl text-sm text-white/55">Passive indicators from observed packet metadata for TCP and UDP port exploration, horizontal and vertical fan-out, and host discovery.</p>
        </div>
        <button type="button" onClick={() => void load()} disabled={loading} className="inline-flex items-center gap-2 rounded border border-cyan/30 px-3 py-2 text-xs text-cyan disabled:opacity-50"><RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh</button>
      </header>

      {pageError && <p role="alert" className="rounded border border-rose-300/20 bg-rose-300/5 p-3 text-sm text-rose-200">{pageError}</p>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-display text-xl">A–B. Service health and observation sources</h2></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Service" value={status?.health || 'UNAVAILABLE'} detail={status?.service || 'Backend status unavailable'} />
          <Metric label="Configuration" value={status?.configuration_state || 'UNCONFIGURED'} detail={status?.configuration_errors?.join(' · ') || `Version ${status?.configuration_version ?? 'Unavailable'}`} />
          <Metric label="Workers" value={fmt(status?.active_worker_count, 0)} detail={(status?.active_sources || []).join(', ') || 'No active detector workers'} />
          <Metric label="Direction classification" value={status?.direction_classification_available ? 'AVAILABLE' : 'UNAVAILABLE'} detail={status?.direction_classification_status || 'Unavailable'} />
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Live capture provider" value={status?.live_sensor?.provider?.provider || 'Unavailable'} detail={status?.live_sensor?.provider?.reason || status?.live_sensor?.provider?.provider_version || 'Provider details unavailable'} />
          <Metric label="Approved live interfaces" value={(status?.live_sensor?.approved_interfaces || []).join(', ') || 'None configured'} detail={`Permission ${status?.live_sensor?.provider?.permission_status || 'Unavailable'}`} />
          <Metric label="Live capture state" value={status?.live_sensor?.status || 'Unavailable'} detail={`Interface ${status?.live_sensor?.interface || 'Unavailable'} · last packet ${fmtTime(status?.live_sensor?.last_received_packet_timestamp)}`} />
          <Metric label="Live capture error" value={status?.live_sensor?.error || 'None reported'} detail="Live start remains restricted to the configured interface allow-list" />
        </div>
        <div className="grid gap-3 sm:grid-cols-3">{['LIVE_SENSOR', 'PCAP_REPLAY', 'HISTORICAL_CAPTURE'].map((type) => {
          const item = status?.sources?.[type];
          return <button type="button" key={type} onClick={() => setActiveSource(type)} className={`rounded border p-3 text-left ${activeSource === type ? 'border-cyan/45 bg-cyan/5' : 'border-white/10 bg-black/20'}`}>
            <p className="text-[10px] uppercase tracking-wider text-white/45">{type.replaceAll('_', ' ')}</p>
            <p className="mt-1 text-sm font-semibold text-cyan">{stateLabel(item)}</p>
            <p className="mt-1 text-[10px] text-white/45">{fmt(item?.packets_processed, 0)} packets · {fmt(item?.alerts_generated, 0)} incidents · capture {item?.capture_id || 'Unavailable'}</p>
          </button>;
        })}</div>
        <p className="text-xs text-white/45">Start or stop passive capture through the existing <Link className="text-cyan hover:underline" to={ROUTES.unidirectionalConsole}>Unidirectional Defense live sensor controls</Link>. This page reports the configured provider, allow-listed interfaces, permission result, packet timestamp, and errors.</p>
        {source?.state === 'WAITING_FOR_TRAFFIC' && <p className="text-xs text-white/45">WAITING_FOR_TRAFFIC · This source has no observed packet updates in the current or latest source run.</p>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex items-center gap-2"><Database size={17} className="text-cyan" /><h2 className="font-display text-xl">C, I–K. Source fan-out and sliding-window observations</h2></div>
          <span className="text-[10px] text-white/45">{source?.source_run_id || 'No source run'} · {source?.capture_id || activeSource}</span></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Packets processed" value={fmt(source?.packets_processed, 0)} />
          <Metric label="Tracked source IPs" value={fmt(source?.tracked_sources, 0)} />
          <Metric label="Tracked destination IPs" value={fmt(source?.tracked_destinations, 0)} />
          <Metric label="Tracked source/port pairs" value={fmt(source?.tracked_ports, 0)} detail={`Queue ${fmt(source?.queue_depth, 0)} / ${fmt(source?.queue_capacity, 0)} · dropped ${fmt(source?.queue_drops, 0)}`} />
        </div>
        {sourceStats.length ? <div className="overflow-x-auto rounded border border-white/10"><table className="w-full min-w-[760px] text-left text-xs"><thead className="bg-black/30 text-white/45"><tr><th className="p-2">Observed source</th><th>Packets</th><th>Flows</th><th>Unique hosts</th><th>Unique ports</th><th>Host fan-out /s</th><th>Port fan-out /s</th><th>Port distribution</th></tr></thead><tbody>{sourceStats.map((item) => <tr key={item.source_ip} className="border-t border-white/5 text-white/75"><td className="p-2 font-mono">{item.source_ip}</td><td>{fmt(item.packets, 0)}</td><td>{fmt(item.unique_directional_flows, 0)}</td><td>{fmt(item.unique_destination_hosts, 0)}</td><td>{fmt(item.unique_destination_ports, 0)}</td><td>{fmt(item.host_exploration_rate_per_second)}</td><td>{fmt(item.port_exploration_rate_per_second)}</td><td>{Object.keys(item.destination_port_distribution || {}).length ? Object.entries(item.destination_port_distribution).map(([port, count]) => `${port}:${count}`).join(' · ') : 'Unavailable'}</td></tr>)}</tbody></table></div>
          : <p className="rounded border border-dashed border-white/15 p-5 text-center text-xs text-white/45">{status?.configuration_valid ? 'WAITING_FOR_TRAFFIC' : 'UNCONFIGURED'} · Source statistics are unavailable until valid thresholds and actual packet updates are present.</p>}
        {windows.length > 0 && <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{windows.map((window) => <article key={`${window.source_ip}-${window.window_seconds}`} className="rounded border border-white/10 bg-black/20 p-3">
          <p className="text-[10px] uppercase tracking-wider text-cyan">{window.source_ip} · {window.window_seconds}s window · {window.window_complete ? 'COMPLETE' : 'INSUFFICIENT_DATA'}</p>
          <p className="mt-2 text-xs text-white/70">{fmt(window.packet_count, 0)} packets · {fmt(window.unique_destination_host_count, 0)} hosts · {fmt(window.unique_destination_port_count, 0)} ports · {fmt(window.unique_directional_flow_count, 0)} flows</p>
          <p className="mt-1 break-all text-[10px] text-white/45">Ports: {JSON.stringify(window.destination_port_distribution)}{window.destination_port_distribution_truncated ? ` · truncated from ${window.destination_port_distribution_total}` : ''}</p>
          <p className="mt-1 text-[10px] text-white/40">Capture timestamp rate: {fmt(window.packets_per_second)} packets/s · span {fmt(window.observed_span_seconds)}s</p>
        </article>)}</div>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><ShieldAlert size={17} className="text-cyan" /><h2 className="font-display text-xl">D–H, J. Detection categories and destination port distribution</h2></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">{CATEGORIES.map((category) => <Metric key={category} label={category.replaceAll('_', ' ')} value={fmt(alertsByCategory[category], 0)} detail="Retained incidents on this page; historical pages use pagination" />)}</div>
        <p className="text-xs text-white/45">TCP port scan, horizontal scan, vertical scan, UDP scan, and host discovery use only explicitly enabled administrator rules. No response packet, host availability, reverse flow, or attack intent is inferred.</p>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex items-center gap-2"><AlertTriangle size={17} className="text-warning" /><h2 className="font-display text-xl">M–O. Observed reconnaissance incidents and evidence explorer</h2></div><span className="text-[10px] text-white/40">Authenticated WebSocket · simulated events excluded</span></div>
        {history.length ? <div className="space-y-3">{history.map((alert) => <article key={alert.alert_id} className="rounded-lg border border-cyan/15 bg-black/20 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2"><div><p className="font-semibold text-cyan">{alert.threat_class} · {alert.severity}</p><p className="mt-1 break-all font-mono text-[10px] text-white/40">{alert.alert_id} · flow {alert.flow_id}</p></div><span className="rounded border border-cyan/20 px-2 py-1 text-[10px] text-cyan">{alert.source_type} · {fmt(alert.confidence_score * 100, 1)}% evidence strength</span></div>
          <div className="mt-2 grid gap-1 text-xs text-white/55 sm:grid-cols-3"><span>{fmtTime(alert.first_observation)} to {fmtTime(alert.last_observation)}</span><span>Capture {alert.capture_id || 'Unavailable'}</span><span>Source {alert.source_ip} · Destination {alert.destination_ip || 'multiple observed hosts'}</span></div>
          <p className="mt-2 text-xs text-white/60">{alert.description}</p><p className="mt-1 text-[10px] text-white/40">{alert.confidence_interpretation} · {alert.severity_interpretation}</p><Evidence alert={alert} />
        </article>)}</div> : <div className="rounded border border-dashed border-white/15 p-6 text-center text-sm text-white/50">No real reconnaissance incidents are retained for this page.</div>}
        <div className="flex items-center justify-between border-t border-white/5 pt-3 text-xs text-white/50"><span>{fmt(historyTotal, 0)} retained incidents</span><div className="flex gap-2"><button disabled={historyOffset <= 0} onClick={() => setHistoryOffset(Math.max(0, historyOffset - historyPageSize))} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Previous</button><button disabled={historyOffset + historyPageSize >= historyTotal} onClick={() => setHistoryOffset(historyOffset + historyPageSize)} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Next</button></div></div>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Database size={17} className="text-cyan" /><h2 className="font-display text-xl">L. Administrator detection configuration</h2></div>
        <Metric label="Administrator access" value={configurationAccess === 'admin' ? 'GRANTED' : configurationAccess === 'forbidden' ? 'DENIED (403)' : configurationAccess === 'analyst' ? 'VIEW ONLY' : configurationAccess.toUpperCase()} detail={`Authenticated role: ${user?.role || 'unavailable'}`} />
        {configurationAccess === 'forbidden' && <p role="alert" className="text-xs text-amber-200">HTTP 403: the current account cannot view or change administrator-only reconnaissance thresholds.</p>}
        {configurationAccess === 'analyst' && <p className="text-xs text-white/50">Analysts can view authorized detection status and history. Only administrators can view or update thresholds.</p>}
        {isAdmin && configurationAccess === 'admin' && <form noValidate onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="recon" />
          <p className="text-xs text-white/50">Configuration state: <strong className="text-cyan">{configuration?.state || 'UNCONFIGURED'}</strong> · version {configuration?.configuration_version ?? 'Unavailable'}. Use backend field names for windows and cooldown; detector configurations are sent as top-level fields. No operational defaults are supplied.</p>
          {configuration?.errors?.map((error) => <p key={error} className="text-xs text-amber-200">{error}</p>)}
          {configurationLoadError.length > 0 && <div role="alert" className="space-y-1 rounded border border-amber-200/20 bg-amber-100/5 p-3 text-xs text-amber-100">
            {configurationLoadError.map((issue, index) => <p key={`${issue.path}-${index}`}><code>{issue.path}</code>: {issue.message}</p>)}
          </div>}
          <p role="status" className="text-xs text-cyan">Editor: {configurationDraft.dirty ? 'UNSAVED DRAFT' : configuration?.configured ? 'SAVED CONFIGURATION' : 'UNCONFIGURED'}</p>
          {configurationDraft.stale && <p role="status" className="text-xs text-amber-200">A newer saved configuration exists on the server. Your draft is preserved; use Reset Draft to load the latest saved values.</p>}
          <label className="block max-w-sm text-xs text-white/70" htmlFor="recon-metrics-publish-interval">Metrics Publishing Interval (Packets) <span className="text-rose-300">*</span>
            <input id="recon-metrics-publish-interval" type="number" inputMode="numeric" min="1" max="1000000" step="1" required
              aria-invalid={configurationError.some((issue) => issue.path === 'metrics_publish_interval_packets')}
              value={configurationDraft.metricsPublishIntervalPackets} onChange={(event) => {
                dispatchConfigurationDraft({ type: 'edit-packet-interval', value: event.target.value });
                setConfigurationError((issues) => issues.filter((issue) => issue.path !== 'metrics_publish_interval_packets'));
              }}
              className="mt-1 block w-full rounded border border-white/15 bg-[#050b14] px-3 py-2 font-mono text-sm text-cyan outline-none focus:border-cyan/50" />
            <span className="mt-1 block text-[10px] text-white/40">Required positive whole packet count, maximum 1,000,000. Time values are not converted to packets.</span>
          </label>
          <label className="block text-xs text-white/70" htmlFor="recon-configuration-json">Detector thresholds and observation settings JSON
            <textarea id="recon-configuration-json" aria-label="Reconnaissance detection configuration JSON"
              aria-invalid={configurationError.some((issue) => issue.path !== 'metrics_publish_interval_packets')}
              value={configurationDraft.configurationText} onChange={(event) => {
                dispatchConfigurationDraft({ type: 'edit-json', value: event.target.value });
                setConfigurationError([]);
                setConfigurationNotice('');
              }} spellCheck="false" rows={18}
              className="mt-1 w-full rounded border border-white/15 bg-[#050b14] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50"
              placeholder={'{\n  "observation_windows_seconds": [1],\n  "alert_cooldown_seconds": 0,\n  "deduplication_scope": "source_destination_category",\n  "tcp_port_scan": { ... }\n}'} />
          </label>
          {configurationNotice && <p role="status" className="rounded border border-amber-200/20 bg-amber-100/5 p-3 text-xs text-amber-100">{configurationNotice}</p>}
          {configurationError.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-300/20 bg-rose-300/5 p-3 text-xs text-rose-200">
            {configurationError.map((issue, index) => <p key={`${issue.path}-${index}`}><code>{issue.path}</code>: {issue.message}</p>)}
          </div>}
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={saving} className="rounded bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-40">{saving ? 'Validating and saving…' : 'Validate and save configuration'}</button>
            <button type="button" disabled={saving || (!configurationDraft.dirty && !configurationDraft.stale)} onClick={resetConfigurationDraft}
              className="rounded border border-white/20 px-4 py-2 text-sm text-white/75 disabled:opacity-40">Reset Draft</button>
          </div>
        </form>}
        {!isAdmin && configurationError.length > 0 && <p role="status" className="text-xs text-white/45">Configuration details are withheld for non-administrator accounts.</p>}
      </section>

      <section className="rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/40">
        P. Provenance: live, PCAP replay, and historical capture are separate source runs. Replay is never labeled as a live sensor. Alerts use the existing authenticated short-lived-ticket WebSocket. Historical analysis runs only through an explicit request. Detection scores are evidence-strength indicators, not calibrated probabilities. No active scan, packet injection, or mitigation is performed.
      </section>
    </main>
  </AppShell>;
}

