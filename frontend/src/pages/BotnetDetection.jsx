import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import { Activity, AlertTriangle, Bot, Database, RefreshCw, Radar } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { botnetConfigurationDraftReducer, initialBotnetConfigurationDraft } from '../lib/botnetConfigurationDraft';
import { buildBotnetConfigurationPayload, BotnetConfigurationPayloadError } from '../lib/botnetConfiguration';

const PREFIX = '/unidirectional/botnet';
const fmt = (value, digits = 3) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'Unavailable' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const fmtTime = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';
const realAlert = (alert) => alert?.origin === 'sih26145' && alert?.simulated !== true;

function Metric({ label, value, detail }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-words text-sm font-semibold text-cyan">{value}</p>
    {detail && <p className="mt-1 break-words text-[10px] text-white/40">{detail}</p>}
  </div>;
}

function validationIssues(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => ({
    path: (item.loc || []).filter((part) => part !== 'body').join('.') || 'configuration',
    message: item.msg || item.message || 'Invalid value.',
  }));
  return [{ path: 'configuration', message: typeof detail === 'string' ? detail : error?.message || 'Request failed.' }];
}

export default function BotnetDetection() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [history, setHistory] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [captures, setCaptures] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [configuration, setConfiguration] = useState(null);
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [draft, dispatchDraft] = useReducer(botnetConfigurationDraftReducer, initialBotnetConfigurationDraft);
  const [formErrors, setFormErrors] = useState([]);
  const [loadErrors, setLoadErrors] = useState([]);
  const [notice, setNotice] = useState('');
  const [pageError, setPageError] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [historyOffset, setHistoryOffset] = useState(0);
  const pageSize = 25;

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    const tasks = [
      api.get(`${PREFIX}/status`),
      api.get(`${PREFIX}/history`, { params: { limit: pageSize, offset: historyOffset } }),
      api.get('/unidirectional/captures', { params: { limit: 100 } }),
    ];
    if (isAdmin) tasks.push(api.get(`${PREFIX}/configuration`));
    const [statusResult, historyResult, capturesResult, configurationResult] = await Promise.allSettled(tasks);
    if (statusResult.status === 'fulfilled') {
      setStatus(statusResult.value.data);
      setPageError('');
    } else {
      setPageError(statusResult.reason?.response?.data?.detail || statusResult.reason?.message || 'Botnet detection status is unavailable.');
    }
    if (historyResult.status === 'fulfilled') {
      setHistory((historyResult.value.data.items || []).filter(realAlert));
      setHistoryTotal(historyResult.value.data.total || 0);
    }
    if (capturesResult.status === 'fulfilled') {
      const completed = (capturesResult.value.data.items || []).filter((capture) => capture.status === 'COMPLETED'
        && Number(capture.packet_metadata_count) > 0);
      setCaptures(completed);
      setSelectedCapture((current) => completed.some((capture) => capture.capture_id === current)
        ? current : completed[0]?.capture_id || '');
    }
    if (isAdmin) {
      if (configurationResult.status === 'fulfilled') {
        setConfiguration(configurationResult.value.data);
        setConfigurationAccess('admin');
        setLoadErrors([]);
        dispatchDraft({ type: 'server-refresh', envelope: configurationResult.value.data });
      } else {
        const error = configurationResult.reason;
        setConfigurationAccess(error?.response?.status === 403 ? 'forbidden' : error?.response?.status === 401 ? 'unauthenticated' : 'unavailable');
        setLoadErrors(validationIssues(error));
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
      if (event?.channel === 'unidirectional_alert' && realAlert(event.payload)
        && event.payload?.detector_version?.startsWith('sih26145-botnet-c2-')) {
        void load({ quiet: true });
      }
    });
    return () => socket.safeClose();
  }, [load]);

  const sources = status?.sources || {};
  const observations = useMemo(() => Object.values(sources)
    .flatMap((source) => source?.latest_observations || [])
    .sort((left, right) => String(right.last_observation || '').localeCompare(String(left.last_observation || '')))
    .slice(0, 100), [sources]);
  const levelSources = Object.entries(sources).filter(([, source]) => source?.analysis_levels);

  async function saveConfiguration(event) {
    event.preventDefault();
    setFormErrors([]);
    setNotice('');
    let payload;
    try {
      if (!draft.text.trim()) throw new BotnetConfigurationPayloadError('configuration', 'Enter the complete administrator configuration JSON.');
      payload = buildBotnetConfigurationPayload(JSON.parse(draft.text));
    } catch (error) {
      setFormErrors([error instanceof BotnetConfigurationPayloadError
        ? { path: error.path, message: error.message }
        : { path: 'configuration', message: `Configuration JSON is invalid: ${error.message}` }]);
      return;
    }
    setSaving(true);
    try {
      const { data: saved } = await api.put(`${PREFIX}/configuration`, payload);
      if (saved?.configuration_valid !== true || !saved.configuration) {
        throw new Error('The API did not return a confirmed saved configuration; the draft was preserved.');
      }
      setConfiguration({ ...saved, state: saved.configuration.enabled ? 'CONFIGURED' : 'DISABLED', configured: true });
      dispatchDraft({ type: 'save-confirmed', envelope: saved });
      setFormErrors([]);
      setNotice(`Configuration saved as version ${saved.configuration_version}.`);
      await load({ quiet: true });
    } catch (error) {
      setFormErrors(validationIssues(error));
    } finally {
      setSaving(false);
    }
  }

  async function analyzeCapture() {
    if (!selectedCapture) return;
    setAnalyzing(true);
    setPageError('');
    try {
      const { data } = await api.post(`${PREFIX}/captures/${encodeURIComponent(selectedCapture)}/analyze`);
      setNotice(`Historical analysis ${data.status}: ${fmt(data.metrics?.packets_processed, 0)} retained packet records processed. Source ${data.capture_id}.`);
      await load({ quiet: true });
    } catch (error) {
      setPageError(error?.response?.data?.detail || error?.message || 'Historical Botnet C2 analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  }

  function resetDraft() {
    dispatchDraft({ type: 'reset-draft', envelope: configuration });
    setFormErrors([]);
    setNotice('Draft reset to the latest backend configuration.');
  }

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 p-4 text-white sm:p-6">
      <header className="glass-card flex flex-wrap items-start justify-between gap-4 border border-white/10 p-5">
        <div>
          <p className="text-[10px] uppercase tracking-[.22em] text-cyan/70">SIH26145 · Feature 5</p>
          <h1 className="mt-1 flex items-center gap-2 font-display text-2xl text-white"><Bot className="text-cyan" /> Botnet Command and Control Detection Engine</h1>
          <p className="mt-2 max-w-4xl text-sm text-white/55">Passive repeated-destination timing indicators from actual Feature 2 packet metadata. Periodicity is suspicious evidence, not proof of infection or C2 attribution.</p>
        </div>
        <button type="button" onClick={() => void load()} disabled={loading} className="inline-flex items-center gap-2 rounded border border-cyan/30 px-3 py-2 text-xs text-cyan disabled:opacity-50"><RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh</button>
      </header>

      {pageError && <p role="alert" className="rounded border border-rose-300/20 bg-rose-300/5 p-3 text-sm text-rose-200">{pageError}</p>}
      {notice && <p role="status" className="rounded border border-cyan/20 bg-cyan/5 p-3 text-sm text-cyan">{notice}</p>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-display text-xl">A–B. Detection service health and actual traffic sources</h2></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Service" value={status?.health || 'UNAVAILABLE'} detail={status?.service || 'Status unavailable'} />
          <Metric label="Configuration" value={status?.configuration_state || 'UNCONFIGURED'} detail={status?.configuration_errors?.join(' · ') || `Version ${status?.configuration_version ?? 'Unavailable'}`} />
          <Metric label="Workers" value={fmt(status?.active_worker_count, 0)} detail={(status?.active_sources || []).join(', ') || 'No active Botnet workers'} />
          <Metric label="Queue" value={`${fmt(status?.queue_depth, 0)} / ${fmt(status?.queue_capacity, 0)}`} detail="Bounded Feature 5 input queue" />
        </div>
        <div className="grid gap-3 sm:grid-cols-3">{['LIVE_SENSOR', 'PCAP_REPLAY', 'HISTORICAL_CAPTURE'].map((type) => {
          const source = sources[type];
          return <article key={type} className="rounded border border-white/10 bg-black/20 p-3">
            <p className="text-[10px] uppercase tracking-wider text-white/45">{type.replaceAll('_', ' ')}</p>
            <p className="mt-1 text-sm font-semibold text-cyan">{source?.state || 'WAITING_FOR_TRAFFIC'}</p>
            <p className="mt-1 break-all text-[10px] text-white/45">Run {source?.source_run_id || 'Unavailable'} · capture {source?.capture_id || 'Unavailable'}</p>
            <p className="mt-1 text-[10px] text-white/45">{fmt(source?.packets_processed, 0)} packets · {fmt(source?.bytes_processed, 0)} bytes · {fmt(source?.metrics?.alerts_generated, 0)} incidents</p>
            <p className="mt-1 text-[10px] text-white/45">{fmt(source?.metrics?.observation_events_processed, 0)} observed events · {fmt(source?.metrics?.communication_events_started, 0)} flow starts · {fmt(source?.metrics?.queue_drops, 0)} queue drops</p>
          </article>;
        })}</div>
        <p className="text-xs text-white/45">Live and replay workers start only through explicit capture actions. Historical analysis runs only when requested below. Replay processing throughput is separate from capture timestamp rates.</p>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex items-center gap-2"><Database size={17} className="text-cyan" /><h2 className="font-display text-xl">C–J. Observed communication and periodicity analysis</h2></div>
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Completed capture for historical Botnet C2 analysis" value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} className="max-w-xs rounded border border-white/15 bg-[#050b14] px-2 py-2 text-xs text-white">
              <option value="">No completed metadata capture available</option>
              {captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id}</option>)}
            </select>
            <button type="button" onClick={() => void analyzeCapture()} disabled={!selectedCapture || analyzing} className="rounded border border-cyan/30 px-3 py-2 text-xs text-cyan disabled:opacity-40">{analyzing ? 'Analyzing…' : 'Analyze historical capture'}</button>
          </div>
        </div>
        {!captures.length && <p className="text-xs text-white/45">No COMPLETED capture with retained packet metadata is available for explicit historical analysis.</p>}
        {observations.length ? <div className="overflow-x-auto rounded border border-white/10">
          <table className="w-full min-w-[1060px] text-left text-xs">
            <thead className="bg-black/30 text-white/45"><tr><th className="p-2">Provenance</th><th>Source → destination</th><th>Service / basis</th><th>Status / window</th><th>Events / packets</th><th>Median interval</th><th>CV / MAD ratio</th><th>Jitter</th><th>Destination concentration</th><th>First / last observed</th></tr></thead>
            <tbody>{observations.map((item, index) => <tr key={`${item.source_run_id}-${item.source_ip}-${item.destination_ip}-${item.destination_port}-${item.protocol}-${item.observation_window_seconds}-${index}`} className="border-t border-white/5 text-white/75">
              <td className="p-2 text-[10px]">{item.source_type}<br /><span className="text-white/40">run {item.source_run_id}</span><br /><span className="text-white/40">capture {item.capture_id || 'Unavailable'}</span></td>
              <td className="font-mono">{item.source_ip} → {item.destination_ip}</td>
              <td>{item.protocol || 'Unavailable'}:{item.destination_port || 'Unavailable'} · {item.observation_basis}</td>
              <td>{item.status} · {item.observation_window_seconds}s</td>
              <td>{fmt(item.communication_event_count, 0)} communication events · {fmt(item.observed_packet_count, 0)} packets</td>
              <td>{fmt(item.median_interval_seconds)}s</td>
              <td>{fmt(item.coefficient_of_variation)} / {fmt(item.median_absolute_deviation_ratio)}</td>
              <td>{fmt(item.timing_jitter_seconds)}s</td>
              <td>{item.destination_concentration === null || item.destination_concentration === undefined ? 'Unavailable' : `${fmt(item.destination_concentration * 100, 1)}%`} · entropy {fmt(item.destination_entropy_bits)} bits</td>
              <td>{fmtTime(item.first_observation)} / {fmtTime(item.last_observation)}</td>
            </tr>)}</tbody>
          </table>
        </div> : <p className="rounded border border-dashed border-white/15 p-6 text-center text-sm text-white/50">WAITING_FOR_TRAFFIC · No timestamped communication observations are available.</p>}
        <div className="space-y-3">{levelSources.map(([sourceType, source]) => <div key={`${sourceType}-${source.source_run_id}`} className="space-y-2">
          <p className="text-[10px] uppercase tracking-wider text-white/40">{sourceType} · run {source.source_run_id || 'Unavailable'} · capture {source.capture_id || 'Unavailable'}</p>
          <div className="grid gap-3 sm:grid-cols-3">{Object.entries(source.analysis_levels).map(([scope, value]) => <Metric key={`${sourceType}-${scope}`} label={scope.replaceAll('_', ' ')} value={fmt(value?.group_count, 0)} detail={`${value?.truncated ? 'Top 50 shown; ' : ''}${value?.items?.length || 0} measured groups`} />)}</div>
        </div>)}</div>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><AlertTriangle size={17} className="text-amber-300" /><h2 className="font-display text-xl">K–O. Evidence-backed Botnet C2 indicators and history</h2></div>
        {history.length ? <div className="space-y-3">{history.map((alert) => <article key={alert.alert_id} className="rounded-lg border border-amber-200/15 bg-black/20 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2"><div><p className="font-semibold text-amber-100">{alert.threat_class} · {alert.severity}</p><p className="mt-1 break-all font-mono text-[10px] text-white/40">Incident {alert.aggregate_incident_id} · {alert.alert_id}</p></div><span className="rounded border border-white/10 px-2 py-1 text-[10px] text-white/55">{alert.source_type} · {fmt(alert.confidence_score * 100, 1)}% evidence strength, not probability</span></div>
          <div className="mt-2 grid gap-1 text-xs text-white/55 sm:grid-cols-3"><span>{alert.source_ip} → {alert.destination_ip}:{alert.destination_port || 'unknown'} ({alert.protocol})</span><span>{fmtTime(alert.first_observation)} to {fmtTime(alert.last_observation)}</span><span>Run {alert.source_run_id} · capture {alert.capture_id || 'Unavailable'} · {alert.observation_window_seconds}s</span></div>
          <p className="mt-2 text-xs text-white/60">{alert.description}</p><p className="mt-1 text-[10px] text-white/40">{alert.confidence_interpretation} Formula: {alert.confidence_formula}</p>
          <details className="mt-3 rounded border border-white/10 bg-black/20 p-3"><summary className="cursor-pointer text-xs text-cyan">Inspect actual timing evidence and flow references</summary>
            <div className="mt-2 space-y-2 text-xs">{(alert.evidence?.items || []).map((item, i) => <p key={`${item.feature}-${i}`} className="border-t border-white/5 pt-2"><span className="text-white/55">{item.feature}</span>: observed <strong>{fmt(item.observed_value, 5)}</strong>{item.threshold !== null && item.threshold !== undefined ? ` · configured ${item.threshold}` : ''}</p>)}
              <p className="break-all text-white/45">Flow IDs ({alert.flow_references_total || alert.flow_ids?.length || 0}): {(alert.flow_ids || []).join(', ') || 'Unavailable'}{alert.flow_references_truncated ? ' · references truncated by configured safety bound' : ''}</p>
            </div>
          </details>
        </article>)}</div> : <p className="rounded border border-dashed border-white/15 p-6 text-center text-sm text-white/50">No real Botnet C2 indicators are retained. No demo or Attack Simulator events are shown.</p>}
        <div className="flex items-center justify-between border-t border-white/5 pt-3 text-xs text-white/50"><span>{fmt(historyTotal, 0)} retained incidents</span><div className="flex gap-2"><button disabled={historyOffset <= 0} onClick={() => setHistoryOffset(Math.max(0, historyOffset - pageSize))} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Previous</button><button disabled={historyOffset + pageSize >= historyTotal} onClick={() => setHistoryOffset(historyOffset + pageSize)} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Next</button></div></div>
        <p className="text-[10px] text-white/40">Historical captures, PCAP replay, and live sensor events retain separate source provenance. A periodic pattern is not a botnet attribution. Destination reputation enrichment: {status?.enrichment_status || 'NOT_AVAILABLE'}.</p>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Radar size={17} className="text-cyan" /><h2 className="font-display text-xl">P. Administrator detection configuration</h2></div>
        <Metric label="Administrator access" value={configurationAccess === 'admin' ? 'GRANTED' : configurationAccess === 'forbidden' ? 'DENIED (403)' : configurationAccess === 'analyst' ? 'VIEW ONLY' : configurationAccess.toUpperCase()} detail={`Authenticated role: ${user?.role || 'unavailable'}`} />
        {configurationAccess === 'forbidden' && <p role="alert" className="text-xs text-amber-200">HTTP 403: the current account cannot view or change Botnet C2 settings.</p>}
        {configurationAccess === 'analyst' && <p className="text-xs text-white/50">Analysts may view authorized status and incidents; configuration values and updates are administrator-only.</p>}
        {isAdmin && configurationAccess === 'admin' && <form noValidate onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="botnet" />
          <p className="text-xs text-white/50">Saved state: <strong className="text-cyan">{configuration?.state || 'UNCONFIGURED'}</strong> · version {configuration?.configuration_version ?? 'Unavailable'}. Editor state: {draft.dirty ? 'UNSAVED DRAFT' : configuration?.configured ? 'SAVED CONFIGURATION' : 'UNCONFIGURED'}.</p>
          {draft.stale && <p role="status" className="text-xs text-amber-200">A newer saved configuration exists. Your draft is preserved; Reset Draft loads the latest backend values.</p>}
          {configuration?.errors?.map((error) => <p key={error} className="text-xs text-amber-200">{error}</p>)}
          {loadErrors.map((issue, index) => <p key={`${issue.path}-${index}`} className="text-xs text-amber-200"><code>{issue.path}</code>: {issue.message}</p>)}
          <p className="text-[10px] leading-5 text-white/40">Required fields: enabled, observation_windows_seconds, minimum_observation_count, minimum_communication_events, maximum_coefficient_of_variation, maximum_median_absolute_deviation_ratio, maximum_timing_jitter_seconds, minimum_periodicity_score, minimum_repeated_destination_count, minimum_destination_concentration, alert_cooldown_seconds, deduplication_scope, metrics_publish_interval_packets, maximum_tracked_sources, maximum_communication_keys, maximum_observations_per_key, maximum_retained_alerts, severity.</p>
          <label className="block text-xs text-white/70" htmlFor="botnet-configuration-json">Complete detection configuration JSON
            <textarea id="botnet-configuration-json" aria-label="Botnet C2 detection configuration JSON" value={draft.text}
              aria-invalid={formErrors.length > 0} onChange={(event) => { dispatchDraft({ type: 'edit', value: event.target.value }); setFormErrors([]); setNotice(''); }}
              spellCheck="false" rows={20} placeholder="Enter all required fields. No operational values are prefilled."
              className="mt-1 w-full rounded border border-white/15 bg-[#050b14] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50" />
          </label>
          {formErrors.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-300/20 bg-rose-300/5 p-3 text-xs text-rose-200">{formErrors.map((issue, index) => <p key={`${issue.path}-${index}`}><code>{issue.path}</code>: {issue.message}</p>)}</div>}
          <div className="flex flex-wrap gap-2"><button type="submit" disabled={saving} className="rounded bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-40">{saving ? 'Validating and saving…' : 'Validate and save configuration'}</button>
            <button type="button" disabled={saving || (!draft.dirty && !draft.stale)} onClick={resetDraft} className="rounded border border-white/20 px-4 py-2 text-sm text-white/75 disabled:opacity-40">Reset Draft</button></div>
        </form>}
      </section>
      <section className="rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/40">Timestamp statistics sort observed timestamps chronologically. Duplicate timestamps contribute zero-length intervals, missing timestamps are excluded, and out-of-order arrivals are counted then ordered by capture time. A single-packet directional flow alone cannot establish periodicity. Replay speed is never used as the network communication rate.</section>
    </main>
  </AppShell>;
}
