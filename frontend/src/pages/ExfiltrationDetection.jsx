import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import { Activity, AlertTriangle, ArrowDownToLine, ArrowUpFromLine, Database, RefreshCw, ShieldAlert, UploadCloud } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { buildExfiltrationConfigurationRequestBody, EXFILTRATION_CONFIGURATION_FIELDS, ExfiltrationConfigurationError, parseExfiltrationConfigurationResponse } from '../lib/exfiltrationConfiguration';
import { exfiltrationConfigurationDraftReducer, initialExfiltrationConfigurationDraft } from '../lib/exfiltrationConfigurationDraft';

const PREFIX = '/unidirectional/exfiltration';
const SOURCE_TYPES = ['LIVE_SENSOR', 'PCAP_REPLAY', 'HISTORICAL_CAPTURE'];
const fmt = (value, digits = 2) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'UNAVAILABLE' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const fmtTime = (value) => value ? new Date(value).toLocaleString() : 'UNAVAILABLE';

function Card({ label, value, detail, icon: Icon = Activity }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <div className="flex items-center justify-between gap-2"><p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p><Icon size={14} className="text-cyan/70" /></div>
    <p className="mt-1 break-all text-sm font-semibold text-cyan">{value ?? 'UNAVAILABLE'}</p>
    {detail && <p className="mt-1 break-words text-[10px] text-white/40">{detail}</p>}
  </div>;
}

function Table({ title, rows, columns, empty = 'WAITING_FOR_TRAFFIC · No observed records.' }) {
  return <section className="glass-card space-y-3 border border-white/10 p-4">
    <h2 className="text-sm font-semibold">{title}</h2>
    {rows?.length ? <div className="max-h-72 overflow-auto"><table className="w-full min-w-[560px] text-left text-xs">
      <thead className="text-white/45"><tr>{columns.map(([label]) => <th key={label} className="border-b border-white/10 p-2 font-normal">{label}</th>)}</tr></thead>
      <tbody>{rows.map((row, index) => <tr key={`${row.flow_id || row.source_ip || row.destination_ip || row.alert_id || index}-${index}`} className="border-b border-white/5 text-white/75">
        {columns.map(([label, render]) => <td key={label} className="max-w-64 break-all p-2">{render(row)}</td>)}
      </tr>)}</tbody>
    </table></div> : <p className="text-xs text-white/45">{empty}</p>}
  </section>;
}

function issueList(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => ({
    path: (item.loc || []).filter((part) => part !== 'body').join('.') || 'configuration',
    message: item.msg || 'Invalid value.',
  }));
  if (error instanceof ExfiltrationConfigurationError) return [{ path: error.field, message: error.message }];
  return [{ path: 'configuration', message: typeof detail === 'string' ? detail : error?.message || 'Request failed.' }];
}

export default function ExfiltrationDetection() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [configuration, setConfiguration] = useState(null);
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [draft, dispatchDraft] = useReducer(exfiltrationConfigurationDraftReducer, initialExfiltrationConfigurationDraft);
  const [flows, setFlows] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [captures, setCaptures] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [selectedSource, setSelectedSource] = useState('PCAP_REPLAY');
  const [selectedWindow, setSelectedWindow] = useState('');
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [formErrors, setFormErrors] = useState([]);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [cancelling, setCancelling] = useState(false);

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    const requests = [
      api.get(`${PREFIX}/status`),
      api.get(`${PREFIX}/flows`, { params: { source_type: selectedSource, limit: 100, offset: 0 } }),
      api.get(`${PREFIX}/history`, { params: { source_type: selectedSource, limit: 100, offset: historyOffset } }),
      api.get('/unidirectional/captures', { params: { limit: 100 } }),
    ];
    if (isAdmin) requests.push(api.get(`${PREFIX}/configuration`, { responseType: 'text' }));
    const [statusResult, flowsResult, historyResult, capturesResult, configurationResult] = await Promise.allSettled(requests);
    if (statusResult.status === 'fulfilled') { setStatus(statusResult.value.data); setLoadError(''); }
    else setLoadError(statusResult.reason?.response?.data?.detail || statusResult.reason?.message || 'Exfiltration status is unavailable.');
    if (flowsResult.status === 'fulfilled') setFlows(flowsResult.value.data.items || []);
    if (historyResult.status === 'fulfilled') {
      setHistory(historyResult.value.data.items || []);
      setHistoryTotal(historyResult.value.data.total || 0);
    }
    if (capturesResult.status === 'fulfilled') {
      const completed = (capturesResult.value.data.items || []).filter((item) => item.status === 'COMPLETED' && Number(item.packet_metadata_count) > 0);
      setCaptures(completed);
      setSelectedCapture((current) => completed.some((item) => item.capture_id === current) ? current : completed[0]?.capture_id || '');
    }
    if (isAdmin) {
      if (configurationResult?.status === 'fulfilled') {
        try {
          const response = typeof configurationResult.value.data === 'string'
            ? parseExfiltrationConfigurationResponse(configurationResult.value.data)
            : { envelope: configurationResult.value.data, configurationText: '' };
          setConfiguration(response.envelope);
          setConfigurationAccess('admin');
          dispatchDraft({ type: 'server-refresh', envelope: {
            ...response.envelope, configuration_text: response.configurationText,
          } });
        } catch (error) {
          setConfigurationAccess('unavailable');
          setLoadError(`Saved Feature 8 configuration could not be decoded: ${error.message}`);
        }
      } else {
        const error = configurationResult?.reason;
        setConfigurationAccess(error?.response?.status === 403 ? 'forbidden' : error?.response?.status === 401 ? 'unauthenticated' : 'unavailable');
      }
    } else setConfigurationAccess('analyst');
    if (!quiet) setLoading(false);
  }, [historyOffset, isAdmin, selectedSource]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { void load({ quiet: true }); }, 8_000);
    return () => window.clearInterval(timer);
  }, [load]);
  useEffect(() => {
    const socket = createAlertsSocket((event) => {
      if (event?.type === 'exfiltration_detection_alert' || event?.type === 'exfiltration_detection_metrics') void load({ quiet: true });
    });
    return () => socket.safeClose();
  }, [load]);

  const source = status?.sources?.[selectedSource] || null;
  const metrics = source?.metrics || {};
  const activeWindows = source?.observation_windows || {};
  const availableWindows = Object.keys(activeWindows);
  const windowKey = availableWindows.includes(selectedWindow) ? selectedWindow : availableWindows.at(-1) || '';
  const windowMetrics = windowKey ? activeWindows[windowKey] : null;
  const direction = source?.directional_totals || {};
  const dirs = direction.directions || {};
  const baselineStatus = source?.baseline_status || status?.sources?.[selectedSource]?.baseline_status || 'BASELINE_UNAVAILABLE';
  const activeFlows = source?.flows || [];
  const visibleFlows = useMemo(() => {
    const byKey = new Map();
    [...flows, ...activeFlows].forEach((flow) => byKey.set(`${flow.source_run_id || ''}:${flow.flow_id || ''}`, flow));
    return [...byKey.values()].filter((flow) => flow.source_type === selectedSource || !flow.source_type).slice(-100);
  }, [activeFlows, flows, selectedSource]);
  const adminUnavailable = configurationAccess === 'forbidden' || configurationAccess === 'unavailable' || configurationAccess === 'unauthenticated';

  async function saveConfiguration(event) {
    event.preventDefault(); setSaving(true); setFormErrors([]); setNotice('');
    try {
      const requestBody = buildExfiltrationConfigurationRequestBody(draft.text);
      const result = await api.put(`${PREFIX}/configuration`, requestBody, {
        headers: { 'Content-Type': 'application/json' },
      });
      setConfiguration({ state: 'CONFIGURED', configured: true, configuration_valid: true,
        configuration_version: result.data.configuration_version, configuration: result.data.configuration });
      dispatchDraft({ type: 'save-confirmed', envelope: {
        configuration_version: result.data.configuration_version, configuration_text: draft.text,
      } });
      setNotice('Configuration saved and reloaded from the backend.');
      await load({ quiet: true });
    } catch (error) { setFormErrors(issueList(error)); }
    finally { setSaving(false); }
  }

  async function analyzeCapture() {
    if (!selectedCapture) return;
    setAnalyzing(true); setNotice(''); setSelectedSource('HISTORICAL_CAPTURE');
    try {
      const result = await api.post(`${PREFIX}/captures/${encodeURIComponent(selectedCapture)}/analyze`);
      setNotice(`Historical analysis completed: ${fmt(result.data?.packets_processed, 0)} observed packets; source remains HISTORICAL_CAPTURE.`);
      await load({ quiet: true });
    } catch (error) { setLoadError(error?.response?.data?.detail || error?.message || 'Historical analysis failed.'); }
    finally { setAnalyzing(false); }
  }

  async function cancelAnalysis() {
    setCancelling(true);
    try {
      await api.post(`${PREFIX}/sources/HISTORICAL_CAPTURE/stop`);
      setNotice('Historical analysis cancellation was requested.');
      await load({ quiet: true });
    } catch (error) { setLoadError(error?.response?.data?.detail || error?.message || 'Cancellation failed.'); }
    finally { setCancelling(false); setAnalyzing(false); }
  }

  const alerts = source?.alerts || history;
  const cards = [
    ['Engine state', status?.state || 'LOADING', status?.metadata_storage?.available ? 'Existing database storage checked' : status?.metadata_storage?.error || 'Storage unavailable', Database],
    ['Traffic source', source?.state || 'WAITING_FOR_TRAFFIC', source?.source_type || selectedSource, Activity],
    ['Packets observed', metrics.packets_processed ?? 0, `${metrics.missing_timestamps || 0} missing capture timestamps`, Activity],
    ['Inbound bytes', direction.available ? dirs.INBOUND?.bytes ?? 0 : 'DIRECTION_UNKNOWN', direction.available ? `${dirs.INBOUND?.packets ?? 0} observed packets` : source?.direction_classification?.reason, ArrowDownToLine],
    ['Outbound bytes', direction.available ? dirs.OUTBOUND?.bytes ?? 0 : 'DIRECTION_UNKNOWN', direction.available ? `${dirs.OUTBOUND?.packets ?? 0} observed packets` : source?.direction_classification?.reason, ArrowUpFromLine],
    ['Out / in byte ratio', windowMetrics?.outbound_to_inbound_byte_ratio?.available ? fmt(windowMetrics.outbound_to_inbound_byte_ratio.value) : 'RATIO_UNAVAILABLE', windowMetrics?.outbound_to_inbound_byte_ratio?.reason || 'Same source run and capture-time window', Activity],
    ['Baseline', baselineStatus, source?.baseline_scope || 'Completed prior observations only', Database],
    ['Alerts in retained history', historyTotal, (metrics.alerts_generated || 0) + ' generated in this run · ' + (metrics.queue_drops || 0) + ' queue drops', ShieldAlert],
  ];

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-5 text-white sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div><p className="text-[10px] uppercase tracking-[0.24em] text-cyan/70">SIH26145 · Feature 8</p>
          <h1 className="mt-1 flex items-center gap-2 text-xl font-semibold"><UploadCloud size={20} className="text-cyan" />Data Exfiltration Detection Engine</h1>
          <p className="mt-1 max-w-3xl text-xs text-white/50">Passive, evidence-backed transfer anomaly indicators. A large transfer alone is not confirmation of exfiltration.</p></div>
        <button type="button" onClick={() => load()} disabled={loading} className="inline-flex items-center gap-2 rounded border border-white/15 px-3 py-2 text-xs hover:border-cyan/50 disabled:opacity-50"><RefreshCw size={14} />Refresh</button>
      </header>

      {(loadError || notice) && <div role="status" className={`rounded border p-3 text-xs ${loadError ? 'border-rose-400/30 bg-rose-400/10 text-rose-100' : 'border-cyan/20 bg-cyan/5 text-cyan/90'}`}>{loadError || notice}</div>}
      {status?.state === 'UNCONFIGURED' && <p className="rounded border border-amber-300/20 bg-amber-300/5 p-3 text-xs text-amber-100">UNCONFIGURED · An administrator must save explicit detection settings before Feature 8 can start processing.</p>}
      {status && ['INVALID', 'UNAVAILABLE', 'DISABLED'].includes(status.state) && <p role="alert" className="rounded border border-rose-300/20 bg-rose-300/5 p-3 text-xs text-rose-100">{status.state} · {status.configuration_errors?.join('; ') || status.metadata_storage?.error || 'Feature 8 is not configured to start analysis.'}</p>}
      {!status?.direction_classification?.available && <p className="rounded border border-amber-300/20 bg-amber-300/5 p-3 text-xs text-amber-100">DIRECTION_UNKNOWN · {status?.direction_classification?.reason || 'Protected network CIDRs have not been validated.'} Directional totals and ratio-based indicators are unavailable.</p>}

      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">{cards.map(([label, value, detail, icon]) => <Card key={label} label={label} value={value} detail={detail} icon={icon} />)}</section>

      <section className="glass-card flex flex-wrap items-center gap-3 border border-white/10 p-4">
        <label className="text-xs text-white/65" htmlFor="exfil-source">Source provenance</label>
        <select id="exfil-source" value={selectedSource} onChange={(event) => setSelectedSource(event.target.value)} className="rounded border border-white/15 bg-slate-900 px-3 py-2 text-xs text-white">
          {SOURCE_TYPES.map((item) => <option key={item}>{item}</option>)}
        </select>
        <span className="text-xs text-white/45">{source?.source_run_id ? `Run ${source.source_run_id}` : 'No retained run for this source.'}</span>
        <span className="text-xs text-white/45">Capture: {source?.capture_id || 'Unavailable'}</span>
        <span className="text-xs text-white/45">Last packet: {source?.metrics?.last_packet_timestamp ? fmtTime(source.metrics.last_packet_timestamp) : 'Unavailable'}</span>
      </section>

      <section className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="glass-card space-y-3 border border-white/10 p-4">
          <div className="flex items-center gap-2"><ArrowUpFromLine size={15} className="text-cyan" /><h2 className="text-sm font-semibold">Directional totals and ratios</h2></div>
          <div className="flex flex-wrap items-center gap-2 text-xs"><label htmlFor="exfil-window" className="text-white/50">Observation window</label>
            <select id="exfil-window" value={windowKey} onChange={(event) => setSelectedWindow(event.target.value)} className="rounded border border-white/15 bg-slate-900 px-2 py-1 text-white">
              {availableWindows.map((window) => <option key={window} value={window}>{window} seconds</option>)}
            </select>
          </div>
          {windowMetrics ? <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            {['inbound', 'outbound', 'internal', 'external', 'unknown'].map((name) => {
              const value = windowMetrics.directional_totals?.[name];
              return <div key={name} className="rounded border border-white/10 p-2"><p className="uppercase text-white/45">{name}</p><p className="mt-1">{value ? `${fmt(value.bytes, 0)} B` : 'Unavailable'}</p><p className="text-white/40">{value ? `${fmt(value.packets, 0)} packets` : ''}</p></div>;
            })}
            <div className="rounded border border-white/10 p-2"><p className="uppercase text-white/45">Outbound bytes/s</p><p className="mt-1">{fmt(windowMetrics.outbound_bytes_per_second?.bytes_per_second)}</p><p className="text-white/40">{windowMetrics.outbound_bytes_per_second?.reason || 'Capture time'}</p></div>
            <div className="rounded border border-white/10 p-2"><p className="uppercase text-white/45">In / out ratio</p><p className="mt-1">{windowMetrics.inbound_to_outbound_byte_ratio?.available ? fmt(windowMetrics.inbound_to_outbound_byte_ratio.value) : 'RATIO_UNAVAILABLE'}</p><p className="text-white/40">{windowMetrics.inbound_to_outbound_byte_ratio?.reason || 'Same capture-time window'}</p></div>
            <div className="rounded border border-white/10 p-2"><p className="uppercase text-white/45">Destination entropy</p><p className="mt-1">{fmt(windowMetrics.destination_distribution_entropy_bits)} bits</p><p className="text-white/40">{windowMetrics.unique_outbound_destinations ?? 'Unavailable'} observed destinations</p></div>
            <div className="rounded border border-white/10 p-2"><p className="uppercase text-white/45">Window retention</p><p className="mt-1">{windowMetrics.window_truncated ? 'TRUNCATED' : 'COMPLETE'}</p><p className="text-white/40">{windowMetrics.state_evictions || 0} evictions</p></div>
          </div> : <p className="text-xs text-white/45">WAITING_FOR_TRAFFIC · No timestamped window observations.</p>}
          <p className="text-[10px] text-white/40">Rates use packet capture timestamps, not replay speed. Aggregate outbound packets/s: {fmt(windowMetrics?.outbound_packets_per_second?.packets_per_second)}. Direction is classified only against explicitly configured protected CIDRs.</p>
        </div>

        <div className="glass-card space-y-3 border border-white/10 p-4">
          <div className="flex items-center gap-2"><Database size={15} className="text-cyan" /><h2 className="text-sm font-semibold">Explicit historical analysis</h2></div>
          <p className="text-xs text-white/50">Select a successfully completed Feature 1 capture. Analysis streams retained packet metadata and uses available Feature 2 flow features.</p>
          <div className="flex flex-wrap gap-2">
            <select aria-label="Completed capture for exfiltration analysis" value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} disabled={!captures.length || analyzing} className="min-w-0 flex-1 rounded border border-white/15 bg-slate-900 px-2 py-2 text-xs text-white">
              {!captures.length && <option value="">No completed capture available</option>}
              {captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id}</option>)}
            </select>
            <button type="button" onClick={analyzeCapture} disabled={!selectedCapture || analyzing || status?.state !== 'CONFIGURED'} className="rounded bg-cyan px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-40">{analyzing ? 'Analyzing…' : 'Analyze completed capture'}</button>
            {source?.state === 'RUNNING' && selectedSource === 'HISTORICAL_CAPTURE' && <button type="button" onClick={cancelAnalysis} disabled={cancelling} className="rounded border border-rose-300/30 px-3 py-2 text-xs text-rose-100 disabled:opacity-40">{cancelling ? 'Stopping…' : 'Cancel'}</button>}
          </div>
          {!captures.length && <p className="text-xs text-amber-100/70">No completed capture with retained packet metadata is available.</p>}
          <p className="text-[10px] text-white/40">Historical analysis is an explicit user action; no worker starts during ordinary backend startup.</p>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-3 xl:grid-cols-2">
        <Table title="Outbound source transfer analysis" rows={source?.source_transfers || []} columns={[
          ['Source IP', (row) => row.source_ip], ['Bytes', (row) => `${fmt(row.outbound_bytes, 0)} B`],
          ['Packets', (row) => fmt(row.outbound_packets, 0)], ['Flows observed', (row) => fmt(row.flow_observation_count, 0)],
          ['Prior history', (row) => row.destination_observation_status || 'UNAVAILABLE'],
          ['Packets/s', (row) => fmt(row.outbound_packets_per_second)],
          ['Bytes/s', (row) => fmt(row.outbound_bytes_per_second)],
        ]} />
        <Table title="Destination transfer concentration" rows={source?.destination_transfers || []} columns={[
          ['Destination', (row) => row.destination_ip], ['Bytes', (row) => `${fmt(row.outbound_bytes, 0)} B`],
          ['Packets', (row) => fmt(row.outbound_packets, 0)], ['Flows observed', (row) => fmt(row.flow_observation_count, 0)],
          ['Concentration', (row) => row.concentration === null ? 'Unavailable' : `${fmt(row.concentration * 100, 2)}%`],
        ]} empty={source?.source_destination_state_truncated ? 'State limit reached; omitted source/destination observations are reported separately.' : undefined} />
      </section>

      <Table title="Directional flow transfer investigation" rows={visibleFlows} columns={[
        ['Flow ID', (row) => row.flow_id], ['Source → destination', (row) => `${row.source_ip || 'Unknown'} → ${row.destination_ip || 'Unknown'}`],
        ['Direction', (row) => row.direction || 'UNKNOWN'], ['Protocol / port', (row) => `${row.protocol || 'UNKNOWN'} / ${row.destination_port ?? '—'}`],
        ['Bytes', (row) => `${fmt(row.byte_count, 0)} B`], ['Rate', (row) => row.bytes_per_second === null ? 'Unavailable' : `${fmt(row.bytes_per_second)} B/s`],
        ['First / last', (row) => `${fmtTime(row.first_observation)} / ${fmtTime(row.last_observation)}`],
      ]} />

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><AlertTriangle size={15} className="text-amber-200" /><h2 className="text-sm font-semibold">Evidence-backed transfer indicators</h2></div>
        <p className="text-[10px] text-white/40">Confidence is unavailable because these configured rules are not calibrated probabilities. Alerts describe suspicious transfer behavior, never confirmed exfiltration.</p>
        <Table title="Alert history" rows={alerts} columns={[
          ['Time', (row) => fmtTime(row.timestamp)], ['Indicator', (row) => row.threat_class], ['Severity', (row) => row.severity],
          ['Flow references', (row) => row.flow_references?.join(', ') || 'Unavailable'], ['Evidence', (row) => <button type="button" className="text-cyan underline" onClick={() => setSelectedAlert(row)}>View evidence</button>],
        ]} />
        <div className="flex items-center justify-between text-xs text-white/45"><span>{historyTotal} retained historical alerts</span>
          <div className="flex gap-2"><button type="button" disabled={!historyOffset} onClick={() => setHistoryOffset((value) => Math.max(0, value - 100))} className="rounded border border-white/15 px-2 py-1 disabled:opacity-40">Previous</button>
            <button type="button" disabled={historyOffset + 100 >= historyTotal} onClick={() => setHistoryOffset((value) => value + 100)} className="rounded border border-white/15 px-2 py-1 disabled:opacity-40">Next</button></div></div>
      </section>

      {selectedAlert && <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={() => setSelectedAlert(null)}>
        <section className="max-h-[85vh] w-full max-w-3xl overflow-auto rounded-xl border border-white/15 bg-slate-950 p-5" onClick={(event) => event.stopPropagation()}>
          <div className="flex items-center justify-between"><h2 className="text-sm font-semibold">{selectedAlert.threat_class} · {selectedAlert.severity}</h2><button onClick={() => setSelectedAlert(null)} className="rounded border border-white/15 px-3 py-1 text-xs">Close</button></div>
          <pre className="mt-3 overflow-auto rounded bg-black/40 p-3 text-[11px] text-white/70">{JSON.stringify({ timestamp: selectedAlert.timestamp, first_observation: selectedAlert.first_observation,
            last_observation: selectedAlert.last_observation, source_type: selectedAlert.source_type, capture_id: selectedAlert.capture_id,
            source_ip: selectedAlert.source_ip, destination_ip: selectedAlert.destination_ip, flow_references: selectedAlert.flow_references,
            outbound_bytes: selectedAlert.outbound_bytes, inbound_bytes: selectedAlert.inbound_bytes,
            observation_window_seconds: selectedAlert.observation_window_seconds, evidence: selectedAlert.evidence }, null, 2)}</pre>
        </section>
      </div>}

      {isAdmin ? <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2"><div><h2 className="text-sm font-semibold">Administrator detection configuration</h2>
          <p className="mt-1 text-xs text-white/45">Access: {configurationAccess === 'admin' ? 'ADMINISTRATOR' : configurationAccess.toUpperCase()} · State: {configuration?.state || 'LOADING'} · Version: {configuration?.configuration_version ?? 'None'} · Unsaved draft: {draft.dirty ? 'Yes' : 'No'}</p></div>
          {draft.stale && <span className="text-xs text-amber-200">Saved configuration changed on the server; this draft is preserved.</span>}</div>
        {adminUnavailable && <p role="alert" className="rounded border border-rose-300/30 bg-rose-300/5 p-3 text-xs text-rose-100">{configurationAccess === 'forbidden' ? 'HTTP 403: your current account cannot view or change administrator settings.' : 'Administrator configuration access is unavailable; the API response has not been treated as a missing route.'}</p>}
        {configuration?.errors?.length > 0 && <div role="alert" className="rounded border border-rose-300/25 bg-rose-300/5 p-3 text-xs text-rose-100">{configuration.errors.map((error) => <p key={error}>{error}</p>)}</div>}
        <p className="text-xs text-white/45">Required fields: {EXFILTRATION_CONFIGURATION_FIELDS.join(', ')}. Thresholds, windows, retention bounds, and severity must be explicitly supplied. Protected CIDRs are read from the existing administrator configuration and are never exposed here.</p>
        <form onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="exfil" />
          <label htmlFor="exfil-config-json" className="block text-xs text-white/70">Complete Feature 8 configuration JSON</label>
          <textarea id="exfil-config-json" value={draft.text} onChange={(event) => { dispatchDraft({ type: 'edit', value: event.target.value }); setFormErrors([]); }} aria-invalid={formErrors.length > 0} rows={20} spellCheck="false" placeholder="Enter a complete JSON object with every required field. No thresholds or operational defaults are inserted." className="w-full rounded border border-white/15 bg-slate-950 p-3 font-mono text-[11px] text-white outline-none focus:border-cyan/50" />
          {formErrors.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-400/25 bg-rose-400/5 p-3 text-xs text-rose-100">{formErrors.map((error, index) => <p key={`${error.path}-${index}`}><strong>{error.path}:</strong> {error.message}</p>)}</div>}
          <div className="flex flex-wrap gap-2"><button type="submit" disabled={saving || configurationAccess !== 'admin'} className="rounded bg-cyan px-4 py-2 text-xs font-semibold text-slate-950 disabled:opacity-40">{saving ? 'Saving…' : 'Save configuration'}</button>
            <button type="button" disabled={!configuration?.configuration} onClick={() => dispatchDraft({ type: 'reset-draft', envelope: configuration })} className="rounded border border-white/15 px-3 py-2 text-xs disabled:opacity-40">Reset draft to saved configuration</button></div>
        </form>
      </section> : <section className="glass-card border border-white/10 p-4 text-xs text-white/50">Analyst access: authorized status, flow records, and alerts are visible. Configuration changes are restricted to administrators.</section>}
    </main>
  </AppShell>;
}
