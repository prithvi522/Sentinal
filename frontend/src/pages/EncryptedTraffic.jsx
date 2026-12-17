import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import { Activity, AlertTriangle, Database, Fingerprint, Globe2, RefreshCw, ShieldAlert, Waypoints } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { buildEncryptedTrafficConfigurationPayload, EncryptedTrafficConfigurationError } from '../lib/encryptedTrafficConfiguration';
import { encryptedTrafficConfigurationDraftReducer, initialEncryptedTrafficConfigurationDraft } from '../lib/encryptedTrafficConfigurationDraft';

const PREFIX = '/unidirectional/encrypted';
const SOURCE_TYPES = ['LIVE_SENSOR', 'PCAP_REPLAY', 'HISTORICAL_CAPTURE'];
const fmt = (value, digits = 3) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'Unavailable' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const fmtTime = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';

function Card({ label, value, detail }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-all text-sm font-semibold text-cyan">{value ?? 'Unavailable'}</p>
    {detail && <p className="mt-1 break-words text-[10px] text-white/40">{detail}</p>}
  </div>;
}

function issueList(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => ({
    path: (item.loc || []).filter((part) => part !== 'body').join('.') || 'configuration',
    message: item.msg || 'Invalid value.',
  }));
  return [{ path: 'configuration', message: typeof detail === 'string' ? detail : error?.message || 'Request failed.' }];
}

function Distribution({ title, values, emptyLabel = 'INSUFFICIENT_DATA' }) {
  const rows = Object.entries(values || {}).sort((left, right) => right[1] - left[1]);
  return <section className="glass-card space-y-3 border border-white/10 p-4">
    <h3 className="text-sm font-semibold">{title}</h3>
    {rows.length ? <div className="max-h-64 space-y-2 overflow-auto">{rows.map(([label, count]) => <div key={label} className="flex items-center justify-between gap-3 border-b border-white/5 pb-1 text-xs">
      <span className="break-all font-mono text-white/70">{label}</span><span className="shrink-0 text-cyan">{fmt(count, 0)}</span>
    </div>)}</div> : <p className="text-xs text-white/45">{emptyLabel}</p>}
  </section>;
}

export default function EncryptedTraffic() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [configuration, setConfiguration] = useState(null);
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [draft, dispatchDraft] = useReducer(encryptedTrafficConfigurationDraftReducer, initialEncryptedTrafficConfigurationDraft);
  const [flows, setFlows] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [intelligence, setIntelligence] = useState({ items: [], total: 0 });
  const [captures, setCaptures] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [selectedSource, setSelectedSource] = useState('PCAP_REPLAY');
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [formErrors, setFormErrors] = useState([]);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [intelDraft, setIntelDraft] = useState({ fingerprint_type: '', fingerprint_value: '', source: '', dataset_version: '', known_application_label: '', provenance: '', reliability: '' });
  const [intelError, setIntelError] = useState('');

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    const requests = [
      api.get(`${PREFIX}/status`),
      api.get(`${PREFIX}/flows`, { params: { source_type: selectedSource, limit: 100, offset: 0 } }),
      api.get(`${PREFIX}/history`, { params: { source_type: selectedSource, limit: 100, offset: historyOffset } }),
      api.get(`${PREFIX}/intelligence`, { params: { limit: 100, offset: 0 } }),
      api.get('/unidirectional/captures', { params: { limit: 100 } }),
    ];
    if (isAdmin) requests.push(api.get(`${PREFIX}/configuration`));
    const [statusResult, flowsResult, historyResult, intelligenceResult, capturesResult, configurationResult] = await Promise.allSettled(requests);
    if (statusResult.status === 'fulfilled') {
      setStatus(statusResult.value.data);
      setLoadError('');
    } else setLoadError(statusResult.reason?.response?.data?.detail || statusResult.reason?.message || 'Encrypted traffic status is unavailable.');
    if (flowsResult.status === 'fulfilled') setFlows(flowsResult.value.data.items || []);
    if (historyResult.status === 'fulfilled') {
      setHistory(historyResult.value.data.items || []);
      setHistoryTotal(historyResult.value.data.total || 0);
    }
    if (intelligenceResult.status === 'fulfilled') setIntelligence(intelligenceResult.value.data);
    if (capturesResult.status === 'fulfilled') {
      const completed = (capturesResult.value.data.items || []).filter((item) => item.status === 'COMPLETED' && Number(item.packet_metadata_count) > 0);
      setCaptures(completed);
      setSelectedCapture((current) => completed.some((item) => item.capture_id === current) ? current : completed[0]?.capture_id || '');
    }
    if (isAdmin) {
      if (configurationResult.status === 'fulfilled') {
        setConfiguration(configurationResult.value.data);
        setConfigurationAccess('admin');
        dispatchDraft({ type: 'server-refresh', envelope: configurationResult.value.data });
      } else {
        const error = configurationResult.reason;
        setConfigurationAccess(error?.response?.status === 403 ? 'forbidden' : error?.response?.status === 401 ? 'unauthenticated' : 'unavailable');
      }
    } else setConfigurationAccess('analyst');
    if (!quiet) setLoading(false);
  }, [historyOffset, isAdmin, selectedSource]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { void load({ quiet: true }); }, 10_000);
    return () => window.clearInterval(timer);
  }, [load]);
  useEffect(() => {
    const socket = createAlertsSocket((event) => {
      if (event?.type === 'encrypted_traffic_alert' || event?.type === 'encrypted_traffic_metrics') void load({ quiet: true });
    });
    return () => socket.safeClose();
  }, [load]);

  const source = status?.sources?.[selectedSource] || null;
  const metrics = source?.metrics || {};
  const currentRunFlows = source?.flows || [];
  const visibleFlows = useMemo(() => {
    const byKey = new Map();
    [...flows, ...currentRunFlows].forEach((flow) => {
      const key = `${flow.source_run_id || ''}:${flow.flow_id || ''}`;
      byKey.set(key, flow);
    });
    return [...byKey.values()].filter((flow) => flow.source_type === selectedSource || !flow.source_type).slice(-100);
  }, [currentRunFlows, flows, selectedSource]);
  const helloMetadata = useMemo(() => visibleFlows.flatMap((flow) => flow.tls_metadata || []), [visibleFlows]);
  const clientHellos = helloMetadata.filter((item) => item.hello_type === 'CLIENT_HELLO');
  const serverHellos = helloMetadata.filter((item) => item.hello_type === 'SERVER_HELLO');
  const quicMetadata = useMemo(() => visibleFlows.flatMap((flow) => flow.quic_metadata || []), [visibleFlows]);
  const sourceReason = source?.reason || status?.configuration_errors?.join(' · ') || '';
  const metricCards = [
    ['Packets received', metrics.packets_received], ['Packets processed', metrics.packets_processed],
    ['TLS candidates', metrics.tls_candidate_packets], ['Visible TLS handshakes', metrics.tls_handshakes_processed],
    ['ClientHello', metrics.client_hellos], ['ServerHello', metrics.server_hellos],
    ['JA3 / JA3S / JA4', `${fmt(metrics.ja3_calculated, 0)} / ${fmt(metrics.ja3s_calculated, 0)} / ${fmt(metrics.ja4_calculated, 0)}`],
    ['QUIC header metadata', metrics.quic_headers_parsed], ['Retained flows', source?.flow_count_retained],
    ['Alerts generated / updated', `${fmt(metrics.alerts_generated, 0)} / ${fmt(metrics.alerts_updated, 0)}`],
    ['Queue depth / drops', `${fmt(status?.queue?.depth, 0)} / ${fmt(metrics.queue_drops, 0)}`],
    ['Incomplete TLS / QUIC truncated', `${fmt(metrics.invalid_or_incomplete_tls, 0)} / ${fmt(metrics.quic_truncated_packets, 0)}`],
  ];

  async function saveConfiguration(event) {
    event.preventDefault();
    setFormErrors([]);
    setNotice('');
    let payload;
    try {
      if (!draft.text.trim()) throw new EncryptedTrafficConfigurationError('configuration', 'Enter a complete administrator configuration. No operational thresholds are prefilled.');
      payload = buildEncryptedTrafficConfigurationPayload(JSON.parse(draft.text));
    } catch (error) {
      setFormErrors([error instanceof EncryptedTrafficConfigurationError
        ? { path: error.path, message: error.message }
        : { path: 'configuration', message: `Configuration JSON is invalid: ${error.message}` }]);
      return;
    }
    setSaving(true);
    try {
      const { data } = await api.put(`${PREFIX}/configuration`, payload);
      if (data?.configuration_valid !== true || !data.configuration) throw new Error('The API did not confirm a saved configuration; the draft remains unchanged.');
      const envelope = { ...data, state: data.configuration.enabled ? 'CONFIGURED' : 'DISABLED', configured: true };
      setConfiguration(envelope);
      dispatchDraft({ type: 'save-confirmed', envelope });
      setNotice(`Configuration saved as version ${data.configuration_version}.`);
      await load({ quiet: true });
    } catch (error) { setFormErrors(issueList(error)); }
    finally { setSaving(false); }
  }

  async function analyzeCapture() {
    if (!selectedCapture) return;
    setAnalyzing(true);
    setNotice('');
    try {
      const { data } = await api.post(`${PREFIX}/captures/${encodeURIComponent(selectedCapture)}/analyze`);
      setSelectedSource('HISTORICAL_CAPTURE');
      setNotice(`Historical metadata analysis completed for ${selectedCapture}. Source: ${data.source_type}; packets processed: ${fmt(data.metrics?.packets_processed, 0)}.`);
      await load({ quiet: true });
    } catch (error) { setLoadError(error?.response?.data?.detail || error?.message || 'Historical encrypted traffic analysis failed.'); }
    finally { setAnalyzing(false); }
  }

  async function openEvidence(alert) {
    setSelectedAlert(alert);
    try {
      const { data } = await api.get(`${PREFIX}/alerts/${encodeURIComponent(alert.alert_id)}/evidence`);
      setSelectedAlert(data.alert || alert);
    } catch (error) { setLoadError(error?.response?.data?.detail || error?.message || 'Alert evidence could not be loaded.'); }
  }

  async function addIntelligence(event) {
    event.preventDefault();
    setIntelError('');
    const reliability = Number(intelDraft.reliability);
    if (!intelDraft.fingerprint_type || !intelDraft.fingerprint_value.trim() || !intelDraft.source.trim()
      || !intelDraft.dataset_version.trim() || !intelDraft.known_application_label.trim()
      || !intelDraft.provenance.trim() || !Number.isFinite(reliability) || reliability < 0 || reliability > 1) {
      setIntelError('Provide every provenance field and a reliability value from 0 to 1.');
      return;
    }
    try {
      await api.post(`${PREFIX}/intelligence`, { ...intelDraft, fingerprint_value: intelDraft.fingerprint_value.trim(), reliability });
      setIntelDraft({ fingerprint_type: '', fingerprint_value: '', source: '', dataset_version: '', known_application_label: '', provenance: '', reliability: '' });
      setNotice('Local fingerprint-intelligence record saved with the supplied provenance.');
      await load({ quiet: true });
    } catch (error) { setIntelError(error?.response?.data?.detail || error?.message || 'Fingerprint-intelligence record could not be saved.'); }
  }

  function resetDraft() {
    dispatchDraft({ type: 'reset-draft', envelope: configuration });
    setFormErrors([]);
    setNotice('Draft reset to the latest saved backend configuration.');
  }

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 p-4 text-white sm:p-6">
      <header className="glass-card flex flex-wrap items-start justify-between gap-4 border border-white/10 p-5">
        <div>
          <p className="text-[10px] uppercase tracking-[.22em] text-cyan/70">SIH26145 · Feature 7</p>
          <h1 className="mt-1 flex items-center gap-2 font-display text-2xl text-white"><Fingerprint className="text-cyan" /> Encrypted Traffic Analysis Engine</h1>
          <p className="mt-2 max-w-4xl text-sm text-white/55">Passive TLS and QUIC metadata analysis. TLS application data and QUIC protected payloads are never decrypted, intercepted, or probed.</p>
        </div>
        <div className="flex items-center gap-2">
          <select aria-label="Encrypted traffic source" value={selectedSource} onChange={(event) => setSelectedSource(event.target.value)} className="rounded border border-white/15 bg-slate-900 px-2 py-2 text-xs text-white">
            {SOURCE_TYPES.map((type) => <option key={type} value={type}>{type.replaceAll('_', ' ')}</option>)}
          </select>
          <button type="button" onClick={() => void load()} disabled={loading} className="inline-flex items-center gap-2 rounded border border-cyan/30 px-3 py-2 text-xs text-cyan disabled:opacity-50"><RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh</button>
        </div>
      </header>

      {loadError && <p role="alert" className="rounded border border-rose-300/20 bg-rose-300/5 p-3 text-sm text-rose-200">{loadError}</p>}
      {notice && <p role="status" className="rounded border border-cyan/20 bg-cyan/5 p-3 text-sm text-cyan">{notice}</p>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-display text-xl">A–B. Service health and traffic-source status</h2></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card label="Service" value={status?.status?.toUpperCase() || 'CHECKING'} detail={status?.service} />
          <Card label="Configuration" value={status?.configuration_state || 'UNCONFIGURED'} detail={status?.configuration_errors?.join(' · ') || `Version ${status?.configuration_version ?? 'Unavailable'}`} />
          <Card label="TLS parser / QUIC parser" value={`${status?.tls_parser?.available ? 'AVAILABLE' : 'UNAVAILABLE'} / ${status?.quic_parser?.available ? 'AVAILABLE' : 'UNAVAILABLE'}`} detail={status?.tls_parser?.ja4} />
          <Card label="Active worker / queue" value={`${fmt(status?.active_worker_count, 0)} / ${fmt(status?.queue?.depth, 0)}`} detail={`Bounded capacity ${fmt(status?.queue?.capacity, 0)}`} />
          <Card label="Selected source" value={source?.state || 'WAITING_FOR_TRAFFIC'} detail={`${selectedSource} · run ${source?.source_run_id || 'Unavailable'} · capture ${source?.capture_id || 'Unavailable'}`} />
          <Card label="Last observed packet" value={fmtTime(metrics.last_packet_timestamp)} detail="Capture timestamp in UTC; replay speed is excluded" />
          <Card label="Fingerprint intelligence" value={status?.fingerprint_intelligence?.state || 'INTELLIGENCE_NOT_CONFIGURED'} detail={`${fmt(status?.fingerprint_intelligence?.record_count, 0)} administrator supplied records`} />
          <Card label="Payload policy" value="DECRYPTION DISABLED" detail={status?.privacy_contract} />
        </div>
        {sourceReason && <p className="text-xs text-amber-200">Configuration/source reason: {sourceReason}</p>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Waypoints size={17} className="text-cyan" /><h2 className="font-display text-xl">C. Observed TLS and QUIC flow overview</h2></div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{metricCards.map(([label, value]) => <Card key={label} label={label} value={value ?? 'Unavailable'} />)}</div>
        {!visibleFlows.length && <p className="rounded border border-dashed border-white/15 p-5 text-center text-sm text-white/50">WAITING_FOR_TRAFFIC · No retained encrypted-flow metadata exists for {selectedSource}.</p>}
        {visibleFlows.length > 0 && <div className="overflow-x-auto rounded border border-white/10"><table className="w-full min-w-[1080px] text-left text-xs">
          <thead className="bg-black/30 text-[10px] uppercase text-white/45"><tr><th className="p-2">Source provenance</th><th>Directional flow</th><th>Classification</th><th>Packets / bytes</th><th>Packet size avg</th><th>Capture rate</th><th>Observed span</th><th>TLS / QUIC metadata</th></tr></thead>
          <tbody>{visibleFlows.map((flow, index) => <tr key={`${flow.source_run_id}-${flow.flow_id}-${index}`} className="border-t border-white/5 text-white/70">
            <td className="p-2">{flow.source_type || selectedSource}<br /><span className="text-[10px] text-white/40">run {flow.source_run_id || 'Unavailable'} / capture {flow.capture_id || 'Unavailable'}</span></td>
            <td className="font-mono">{flow.source_ip || 'Unknown'}:{flow.source_port || '—'} → {flow.destination_ip || 'Unknown'}:{flow.destination_port || '—'}</td>
            <td>{flow.protocol_classification || 'Unavailable'}<br /><span className="text-[10px] text-white/40">{flow.transport_protocol || 'transport unavailable'}</span></td>
            <td>{fmt(flow.packet_count, 0)} / {fmt(flow.byte_count, 0)}</td>
            <td>{fmt(flow.packet_size?.mean)} bytes · {flow.packet_size?.reason || 'sampled observations'}</td>
            <td>{fmt(flow.capture_time_packets_per_second)} packets/s<br /><span className="text-[10px] text-white/40">capture timestamps only</span></td>
            <td>{fmtTime(flow.first_observation)}<br />{fmtTime(flow.last_observation)}</td>
            <td>{flow.tls_metadata?.length ? `${flow.tls_metadata.length} TLS records/hellos` : ''}{flow.quic_metadata?.length ? ` ${flow.quic_metadata.length} QUIC headers` : ''}{!flow.tls_metadata?.length && !flow.quic_metadata?.length ? 'Metadata not retained' : ''}</td>
          </tr>)}</tbody>
        </table></div>}
      </section>

      <section className="grid gap-4 lg:grid-cols-3">
        <Distribution title="D. TLS version distribution" values={metrics.tls_version_counts} emptyLabel="TLS_METADATA_NOT_OBSERVED" />
        <Distribution title="E. Cipher suite explorer" values={metrics.cipher_suite_counts} emptyLabel="TLS_METADATA_NOT_OBSERVED" />
        <Distribution title="ALPN protocol distribution" values={metrics.alpn_counts} emptyLabel="TLS_METADATA_NOT_OBSERVED" />
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <MetadataExplorer title="F. ClientHello metadata explorer" rows={clientHellos} type="CLIENT_HELLO" />
        <MetadataExplorer title="G. ServerHello metadata explorer" rows={serverHellos} type="SERVER_HELLO" />
        <FingerprintExplorer title="H. JA3 fingerprint explorer" rows={clientHellos} fingerprint="ja3" unavailable="JA3_UNAVAILABLE" />
        <FingerprintExplorer title="I. JA3S fingerprint explorer" rows={serverHellos} fingerprint="ja3s" unavailable="JA3S_NOT_OBSERVED" />
        <FingerprintExplorer title="J. JA4-compatible TLS fingerprint explorer" rows={clientHellos} fingerprint="ja4" unavailable="JA4_UNAVAILABLE" />
        <section className="glass-card space-y-3 border border-white/10 p-4">
          <h3 className="text-sm font-semibold">L. QUIC visible header metadata</h3>
          {quicMetadata.length ? <div className="max-h-72 space-y-2 overflow-auto">{quicMetadata.slice(-50).reverse().map((item, index) => <pre key={`${item.timestamp}-${index}`} className="overflow-auto rounded border border-white/10 bg-black/20 p-2 text-[10px] text-white/65">{JSON.stringify(item, null, 2)}</pre>)}</div>
            : <p className="text-xs text-white/45">QUIC_METADATA_UNAVAILABLE · No QUIC candidate header metadata was retained.</p>}
          <p className="text-[10px] text-white/40">Long-header invariant fields only. Protected payload and short-header connection IDs are unavailable without header protection removal, which this engine does not perform.</p>
        </section>
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <section className="glass-card space-y-3 border border-white/10 p-4">
          <h3 className="text-sm font-semibold">M. Packet size sequence analysis</h3>
          {visibleFlows.length ? visibleFlows.slice(-30).map((flow) => <div key={flow.flow_id} className="border-b border-white/5 pb-2 text-xs text-white/65">
            <p className="font-mono">{flow.flow_id}</p><p>Observed sample {fmt(flow.packet_size?.count, 0)} packets · min {fmt(flow.packet_size?.minimum)} · mean {fmt(flow.packet_size?.mean)} · max {fmt(flow.packet_size?.maximum)} bytes</p>
            <p className="break-all text-[10px] text-white/40">Sequence sample: {(flow.packet_size_samples || []).join(', ') || 'INSUFFICIENT_DATA'}</p>
          </div>) : <p className="text-xs text-white/45">INSUFFICIENT_DATA</p>}
        </section>
        <section className="glass-card space-y-3 border border-white/10 p-4">
          <h3 className="text-sm font-semibold">N. Inter-arrival timing analysis</h3>
          {visibleFlows.length ? visibleFlows.slice(-30).map((flow) => <div key={flow.flow_id} className="border-b border-white/5 pb-2 text-xs text-white/65">
            <p className="font-mono">{flow.flow_id}</p><p>Intervals {fmt(flow.inter_arrival_seconds?.count, 0)} · mean {fmt(flow.inter_arrival_seconds?.mean)} s · median {fmt(flow.inter_arrival_seconds?.median)} s · jitter σ {fmt(flow.inter_arrival_seconds?.standard_deviation)} s</p>
            <p className="text-[10px] text-white/40">{flow.inter_arrival_seconds?.reason || 'Observed packet timestamp intervals'} · capture timestamps only.</p>
          </div>) : <p className="text-xs text-white/45">INSUFFICIENT_DATA</p>}
        </section>
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <section className="glass-card space-y-3 border border-white/10 p-4">
          <div className="flex items-center gap-2"><Database size={16} className="text-cyan" /><h2 className="text-sm font-semibold">K. Local fingerprint intelligence</h2></div>
          <p className="text-xs text-white/50">{status?.fingerprint_intelligence?.state || 'INTELLIGENCE_NOT_CONFIGURED'} · local administrator supplied records only; absence is not a malicious reputation.</p>
          {intelligence.items?.length ? <div className="max-h-64 space-y-2 overflow-auto">{intelligence.items.map((item) => <article key={`${item.fingerprint_type}-${item.fingerprint_value}-${item.source}-${item.dataset_version}`} className="rounded border border-white/10 bg-black/20 p-2 text-[10px]">
            <p className="break-all font-mono text-cyan">{item.fingerprint_type}: {item.fingerprint_value}</p><p className="mt-1 text-white/65">{item.known_application_label} · reliability {fmt(item.reliability, 3)}</p><p className="text-white/40">{item.source} · dataset {item.dataset_version} · {item.provenance}</p>
          </article>)}</div> : <p className="text-xs text-white/45">INTELLIGENCE_NOT_CONFIGURED · No fingerprint reputation is inferred.</p>}
          {isAdmin && <details className="rounded border border-white/10 p-3"><summary className="cursor-pointer text-xs text-cyan">Import a local fingerprint record</summary>
            <form onSubmit={addIntelligence} className="mt-3 grid gap-2 sm:grid-cols-2">
              <select aria-label="Fingerprint type" value={intelDraft.fingerprint_type} onChange={(event) => setIntelDraft({ ...intelDraft, fingerprint_type: event.target.value })} className="rounded border border-white/15 bg-slate-900 p-2 text-xs text-white"><option value="">Select type</option><option>JA3</option><option>JA3S</option><option>JA4</option></select>
              {['fingerprint_value', 'source', 'dataset_version', 'known_application_label', 'provenance', 'reliability'].map((field) => <input key={field} aria-label={field.replaceAll('_', ' ')} placeholder={field.replaceAll('_', ' ')} value={intelDraft[field]} onChange={(event) => setIntelDraft({ ...intelDraft, [field]: event.target.value })} className="rounded border border-white/15 bg-[#050b14] p-2 text-xs text-white" />)}
              {intelError && <p role="alert" className="text-xs text-rose-200 sm:col-span-2">{intelError}</p>}
              <button className="rounded bg-cyan px-3 py-2 text-xs font-semibold text-black sm:col-span-2">Save supplied record</button>
            </form>
          </details>}
        </section>
        <section className="glass-card space-y-3 border border-white/10 p-4">
          <div className="flex items-center gap-2"><ShieldAlert size={16} className="text-cyan" /><h2 className="text-sm font-semibold">O. Explicit historical capture analysis</h2></div>
          <p className="text-xs text-white/50">Analyze retained Feature 1 metadata only. This action does not transmit captured traffic.</p>
          <div className="flex gap-2"><select aria-label="Completed capture for encrypted traffic analysis" value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} disabled={!captures.length || analyzing} className="min-w-0 flex-1 rounded border border-white/15 bg-slate-900 px-2 py-2 text-xs text-white">
            {!captures.length && <option value="">No completed capture with retained metadata</option>}{captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id}</option>)}
          </select><button type="button" onClick={() => void analyzeCapture()} disabled={!selectedCapture || analyzing} className="rounded bg-cyan px-3 py-2 text-xs font-semibold text-black disabled:opacity-40">{analyzing ? 'Analyzing…' : 'Analyze capture'}</button></div>
          {!captures.length && <p className="text-xs text-white/45">No COMPLETED capture with retained packet metadata is available.</p>}
        </section>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><AlertTriangle size={16} className="text-amber-300" /><h2 className="text-sm font-semibold">P–R. Evidence-based encrypted traffic alerts and history</h2></div>
        {history.length ? <div className="space-y-2">{history.map((alert) => <button key={alert.alert_id} type="button" onClick={() => void openEvidence(alert)} className="flex w-full flex-wrap items-center justify-between gap-2 rounded border border-white/10 bg-black/20 p-3 text-left hover:border-cyan/30">
          <div><p className="text-xs font-semibold text-cyan">{alert.threat_class} · {alert.severity}</p><p className="mt-1 font-mono text-[10px] text-white/45">Incident {alert.aggregate_incident_id} · flow {alert.flow_id}</p><p className="mt-1 text-[10px] text-white/40">{alert.source_type} · run {alert.source_run_id} · capture {alert.capture_id || 'Unavailable'} · {fmtTime(alert.timestamp)}</p></div>
          <div className="text-right text-[10px] text-white/45"><p>Confidence: {alert.confidence_score ?? 'Not assigned'}</p><p>Flows: {alert.flow_references?.length || 0}</p></div>
        </button>)}</div> : <p className="text-xs text-white/45">No evidence-backed encrypted traffic alerts are retained for {selectedSource}; no demo alerts are shown.</p>}
        <div className="flex items-center justify-between border-t border-white/5 pt-3 text-xs text-white/50"><span>{fmt(historyTotal, 0)} retained alerts · source {selectedSource}</span><div className="flex gap-2"><button disabled={historyOffset <= 0} onClick={() => setHistoryOffset(Math.max(0, historyOffset - 100))} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Previous</button><button disabled={historyOffset + 100 >= historyTotal} onClick={() => setHistoryOffset(historyOffset + 100)} className="rounded border border-white/15 px-3 py-1 disabled:opacity-30">Next</button></div></div>
        <p className="text-[10px] text-white/40">Alert confidence is not assigned as a probability. Incidents retain actual evidence, detector version, flow reference, capture timestamp, and source provenance.</p>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <h2 className="text-sm font-semibold">S. Source provenance and observation windows</h2>
        <p className="text-xs text-white/50">Source type: {source?.source_type || selectedSource} · run: {source?.source_run_id || 'Unavailable'} · capture: {source?.capture_id || 'Unavailable'} · first/last packet times are from capture metadata.</p>
        {source?.observation_windows && Object.entries(source.observation_windows).length ? <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">{Object.entries(source.observation_windows).map(([seconds, item]) => <Card key={seconds} label={`${seconds}s configured window`} value={`${fmt(item.observation_count, 0)} observations`} detail={`TLS versions ${Object.keys(item.tls_version_counts || {}).length} · fingerprints ${Object.keys(item.fingerprint_counts || {}).length} · destinations ${Object.keys(item.destination_counts || {}).length}`} />)}</div>
          : <p className="text-xs text-white/45">UNCONFIGURED or WAITING_FOR_TRAFFIC · no measured windows available.</p>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <h2 className="text-sm font-semibold">Administrator configuration</h2>
        <Card label="Administrator access" value={configurationAccess === 'admin' ? 'GRANTED' : configurationAccess === 'forbidden' ? 'DENIED (403)' : configurationAccess === 'analyst' ? 'VIEW ONLY' : configurationAccess.toUpperCase()} detail={`Authenticated role: ${user?.role || 'unavailable'} · saved state: ${configuration?.state || status?.configuration_state || 'UNCONFIGURED'}`} />
        {configurationAccess === 'forbidden' && <p role="alert" className="text-xs text-rose-200">The backend returned HTTP 403. Your current session cannot access administrator configuration; authorization is not bypassed.</p>}
        {configurationAccess === 'analyst' && <p className="text-xs text-white/50">Analysts may view authorized status and evidence. Configuration values and updates are administrator-only.</p>}
        {configurationAccess === 'unauthenticated' && <p className="text-xs text-rose-200">HTTP 401: sign in again to access administrator settings.</p>}
        {isAdmin && configurationAccess === 'admin' && <form onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="encrypted" />
          {draft.stale && <p role="status" className="text-xs text-amber-200">A newer saved configuration exists. Your unsaved draft is preserved; Reset Draft loads the current backend version.</p>}
          <p className="text-xs text-white/50">The server schema requires explicit switches, windows, retention bounds, deduplication scope, packet publishing interval, and thresholds for each enabled analyzer. No operational values are prefilled.</p>
          <label className="block text-xs text-white/70" htmlFor="encrypted-traffic-configuration">Complete Feature 7 configuration JSON
            <textarea id="encrypted-traffic-configuration" value={draft.text} onChange={(event) => { dispatchDraft({ type: 'edit', value: event.target.value }); setFormErrors([]); }} aria-invalid={formErrors.length > 0} rows={23} spellCheck="false" placeholder="Enter the complete administrator configuration. Thresholds are intentionally blank until supplied."
              className="mt-1 w-full rounded-lg border border-white/15 bg-[#050a12] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50" />
          </label>
          {formErrors.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-400/30 bg-rose-500/10 p-3">{formErrors.map((error, index) => <p key={`${error.path}-${index}`} className="text-xs text-rose-100"><span className="font-mono">{error.path}:</span> {error.message}</p>)}</div>}
          <div className="flex gap-2"><button type="submit" disabled={saving} className="rounded bg-cyan px-4 py-2 text-xs font-semibold text-black disabled:opacity-40">{saving ? 'Validating and saving…' : 'Validate and save configuration'}</button><button type="button" onClick={resetDraft} disabled={saving || (!draft.dirty && !draft.stale)} className="rounded border border-white/15 px-4 py-2 text-xs text-white/70 disabled:opacity-40">Reset Draft</button></div>
        </form>}
        {isAdmin && configurationAccess !== 'admin' && configurationAccess !== 'forbidden' && configurationAccess !== 'unauthenticated' && <p className="text-xs text-amber-200">Administrator configuration is {status?.configuration_state || 'UNAVAILABLE'}. The form will load when the authorized configuration API is available.</p>}
      </section>

      {selectedAlert && <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" onClick={() => setSelectedAlert(null)}>
        <div className="max-h-[85vh] w-full max-w-4xl overflow-auto rounded-xl border border-cyan/30 bg-[#07101d] p-4" onClick={(event) => event.stopPropagation()}>
          <div className="flex justify-between gap-3"><div><p className="text-xs uppercase text-cyan">{selectedAlert.threat_class} · {selectedAlert.severity}</p><p className="mt-1 text-[10px] text-white/40">{selectedAlert.source_type} · flow {selectedAlert.flow_id}</p></div><button type="button" onClick={() => setSelectedAlert(null)} className="text-xs text-white/60">Close</button></div>
          <pre className="mt-3 overflow-auto rounded bg-black/40 p-3 text-[10px] text-white/70">{JSON.stringify(selectedAlert.evidence || selectedAlert, null, 2)}</pre>
        </div>
      </div>}
    </main>
  </AppShell>;
}

function MetadataExplorer({ title, rows, type }) {
  return <section className="glass-card space-y-3 border border-white/10 p-4">
    <h3 className="text-sm font-semibold">{title}</h3>
    {rows.length ? <div className="max-h-80 space-y-2 overflow-auto">{rows.slice(-30).reverse().map((item, index) => <article key={`${item.flow_id}-${item.timestamp}-${index}`} className="rounded border border-white/10 bg-black/20 p-2">
      <p className="text-[10px] text-white/40">{type} · {fmtTime(item.timestamp)} · flow {item.flow_id || 'Unavailable'}</p>
      <pre className="mt-1 overflow-auto text-[10px] text-white/70">{JSON.stringify(item, null, 2)}</pre>
    </article>)}</div> : <p className="text-xs text-white/45">{type === 'SERVER_HELLO' ? 'JA3S_NOT_OBSERVED' : 'TLS_METADATA_NOT_OBSERVED'} · No visible complete hello is retained.</p>}
  </section>;
}

function FingerprintExplorer({ title, rows, fingerprint, unavailable }) {
  const values = rows.filter((item) => item[fingerprint]).map((item) => ({
    fingerprint: item[fingerprint], canonical: item[`${fingerprint}_canonical`], timestamp: item.timestamp,
    flow_id: item.flow_id, parser_version: item.parser_version, status: item[`${fingerprint}_status`],
  }));
  return <section className="glass-card space-y-3 border border-white/10 p-4">
    <h3 className="text-sm font-semibold">{title}</h3>
    {values.length ? <div className="max-h-72 space-y-2 overflow-auto">{values.slice(-30).reverse().map((item, index) => <article key={`${item.flow_id}-${item.fingerprint}-${index}`} className="rounded border border-white/10 bg-black/20 p-2 text-[10px]">
      <p className="break-all font-mono text-cyan">{item.fingerprint}</p><p className="mt-1 break-all font-mono text-white/50">Canonical: {item.canonical || 'Unavailable'}</p><p className="text-white/40">{item.status} · {item.parser_version} · flow {item.flow_id} · {fmtTime(item.timestamp)}</p>
    </article>)}</div> : <p className="text-xs text-white/45">{unavailable} · No actual fingerprint is available in the selected source.</p>}
  </section>;
}
