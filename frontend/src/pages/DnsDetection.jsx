import { useCallback, useEffect, useMemo, useReducer, useState } from 'react';
import { Activity, AlertTriangle, Database, Globe2, RefreshCw, ShieldAlert } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { buildDnsConfigurationPayload, DnsConfigurationPayloadError } from '../lib/dnsConfiguration';
import { dnsConfigurationDraftReducer, initialDnsConfigurationDraft } from '../lib/dnsConfigurationDraft';

const PREFIX = '/unidirectional/dns';
const fmt = (value, digits = 3) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'Unavailable' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const time = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';
const qtypeName = (value) => ({ '1': 'A', '2': 'NS', '5': 'CNAME', '6': 'SOA', '12': 'PTR', '15': 'MX', '16': 'TXT', '28': 'AAAA', '33': 'SRV' }[String(value)] || `TYPE ${value}`);

function Card({ label, value, detail }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-words text-sm font-semibold text-cyan">{value}</p>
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

export default function DnsDetection() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [history, setHistory] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [selectedSource, setSelectedSource] = useState('PCAP_REPLAY');
  const [configuration, setConfiguration] = useState(null);
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [draft, dispatchDraft] = useReducer(dnsConfigurationDraftReducer, initialDnsConfigurationDraft);
  const [formErrors, setFormErrors] = useState([]);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    const requests = [
      api.get(`${PREFIX}/status`),
      api.get(`${PREFIX}/history`, { params: { limit: 100, offset: 0 } }),
      api.get('/unidirectional/captures', { params: { limit: 100 } }),
    ];
    if (isAdmin) requests.push(api.get(`${PREFIX}/configuration`));
    const [statusResult, historyResult, capturesResult, configurationResult] = await Promise.allSettled(requests);
    if (statusResult.status === 'fulfilled') {
      setStatus(statusResult.value.data);
      setLoadError('');
    } else {
      setLoadError(statusResult.reason?.response?.data?.detail || statusResult.reason?.message || 'DNS detection status is unavailable.');
    }
    if (historyResult.status === 'fulfilled') setHistory(historyResult.value.data.items || []);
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
  }, [isAdmin]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { void load({ quiet: true }); }, 10000);
    return () => window.clearInterval(timer);
  }, [load]);
  useEffect(() => {
    const socket = createAlertsSocket((event) => {
      if (event?.type === 'dns_detection_alert' || event?.type === 'dns_detection_metrics') void load({ quiet: true });
    });
    return () => socket.safeClose();
  }, [load]);

  const source = status?.sources?.[selectedSource] || null;
  const metrics = source?.metrics || {};
  const features = source?.analysis_features || {};
  const domains = useMemo(() => features.domain_samples || [], [features.domain_samples]);
  const queryTypes = useMemo(() => Object.entries(features.query_type_counts || {}), [features.query_type_counts]);
  const timeline = useMemo(() => features.query_timeline_per_minute || [], [features.query_timeline_per_minute]);
  const encryptedTotal = Number(metrics.encrypted_dns_candidates?.dns_over_tls || 0) + Number(metrics.encrypted_dns_candidates?.https_or_quic || 0);

  async function saveConfiguration(event) {
    event.preventDefault();
    setFormErrors([]);
    setNotice('');
    let payload;
    try {
      if (!draft.text.trim()) throw new DnsConfigurationPayloadError('configuration', 'Enter an explicit administrator configuration. No operational thresholds are supplied by this module.');
      payload = buildDnsConfigurationPayload(JSON.parse(draft.text));
    } catch (error) {
      setFormErrors([error instanceof DnsConfigurationPayloadError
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
    } catch (error) {
      setFormErrors(issueList(error));
    } finally { setSaving(false); }
  }

  async function analyzeCapture() {
    if (!selectedCapture) return;
    setAnalyzing(true);
    setNotice('');
    try {
      const { data } = await api.post(`${PREFIX}/captures/${encodeURIComponent(selectedCapture)}/analyze`);
      setSelectedSource('HISTORICAL_CAPTURE');
      setNotice(`Historical analysis completed for ${data.capture_id || selectedCapture}; ${fmt(data.metrics?.dns_queries, 0)} DNS queries observed.`);
      await load({ quiet: true });
    } catch (error) {
      setLoadError(error?.response?.data?.detail || error?.message || 'Historical DNS analysis failed.');
    } finally { setAnalyzing(false); }
  }

  async function openAlertEvidence(alert) {
    setSelectedAlert(alert);
    try {
      const { data } = await api.get(`${PREFIX}/alerts/${encodeURIComponent(alert.alert_id)}/evidence`);
      setSelectedAlert(data.alert || alert);
    } catch (error) {
      setLoadError(error?.response?.data?.detail || error?.message || 'Alert evidence could not be loaded.');
    }
  }

  function resetDraft() {
    dispatchDraft({ type: 'reset-draft', envelope: configuration });
    setFormErrors([]);
    setNotice('Draft reset to the latest saved configuration.');
  }

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 p-4 text-white sm:p-6">
      <header className="glass-card flex flex-wrap items-start justify-between gap-4 border border-white/10 p-5">
        <div>
          <p className="text-[10px] uppercase tracking-[.22em] text-cyan/70">SIH26145 · Feature 6</p>
          <h1 className="mt-1 flex items-center gap-2 font-display text-2xl text-white"><Globe2 className="text-cyan" /> DGA &amp; DNS Tunnelling Detection</h1>
          <p className="mt-2 max-w-4xl text-sm text-white/55">Passive DGA, tunnelling and configured DNS query anomaly indicators from visible metadata. Domain characteristics are evidence, not malware attribution; encrypted DNS content is never decrypted.</p>
        </div>
        <button type="button" onClick={() => void load()} disabled={loading} className="inline-flex items-center gap-2 rounded border border-cyan/30 px-3 py-2 text-xs text-cyan disabled:opacity-50"><RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh</button>
      </header>

      {loadError && <div className="rounded-lg border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-100">{loadError}</div>}
      {notice && <div className="rounded-lg border border-cyan/30 bg-cyan/10 p-3 text-sm text-cyan-100">{notice}</div>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Activity size={16} className="text-cyan" /> Service health &amp; source provenance</h2>
          <label className="text-xs text-white/60">Source <select value={selectedSource} onChange={(event) => setSelectedSource(event.target.value)} className="ml-2 rounded border border-white/15 bg-slate-900 px-2 py-1 text-white">
            <option value="LIVE_SENSOR">LIVE_SENSOR</option><option value="PCAP_REPLAY">PCAP_REPLAY</option><option value="HISTORICAL_CAPTURE">HISTORICAL_CAPTURE</option>
          </select></label>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card label="DNS detection service" value={status?.status?.toUpperCase() || 'CHECKING'} detail={status?.configuration_state || 'Checking configuration'} />
          <Card label="DNS parser" value={status?.parser?.available ? 'AVAILABLE' : 'UNAVAILABLE'} detail={status?.parser?.reason || 'Scapy DNS question metadata'} />
          <Card label="Selected source" value={source?.state || 'WAITING_FOR_DNS_TRAFFIC'} detail={`${selectedSource}${source?.capture_id ? ` · ${source.capture_id}` : ''}`} />
          <Card label="Active workers" value={fmt(status?.active_worker_count, 0)} detail="Only an explicit ingest or analysis action starts a worker" />
        </div>
        {status?.service_reason && <p className="text-xs text-amber-200">Service reason: {status.service_reason}</p>}
        {status?.configuration_errors?.length > 0 && <p className="text-xs text-amber-200">{status.configuration_errors.join(' · ')}</p>}
        <p className="text-[11px] text-white/45">{status?.parser?.encrypted_dns_content || 'Encrypted DNS content is unavailable.'}{encryptedTotal > 0 && ` · ${encryptedTotal} encrypted transport candidates observed; these are not asserted to be DNS queries.`}</p>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Database size={16} className="text-cyan" /> Observed DNS traffic</h2>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card label="Observed DNS queries" value={fmt(metrics.dns_queries, 0)} detail={`${fmt(metrics.dns_responses_observed, 0)} responses separately observed`} />
          <Card label="Unique names retained" value={fmt(source?.unique_domain_count_retained, 0)} detail={`${fmt(features.unique_domain_count, 0)} names in selected observation window`} />
          <Card label="Malformed candidate packets" value={fmt(metrics.malformed_dns_packets, 0)} detail={`${fmt(metrics.invalid_query_names, 0)} invalid names · ${fmt(metrics.empty_question_packets, 0)} empty questions`} />
          <Card label="Detection alerts" value={fmt(metrics.alerts_generated, 0)} detail={`${fmt(metrics.alerts_updated, 0)} aggregated updates`} />
        </div>
        {metrics.dns_queries ? <p className="text-[11px] text-white/45">Rates use packet capture timestamps in UTC. Replay processing speed is excluded. {source?.timestamp_semantics}</p>
          : <p className="rounded border border-white/10 bg-black/20 p-3 text-xs text-white/55">WAITING_FOR_DNS_TRAFFIC · No parsed DNS query has been observed for this source. DNS-over-HTTPS and DNS-over-TLS payloads are ENCRYPTED_CONTENT_UNAVAILABLE.</p>}
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <div className="glass-card space-y-3 border border-white/10 p-4">
          <h2 className="text-sm font-semibold">Observation window &amp; query frequency</h2>
          {Object.entries(source?.observation_windows || {}).length ? Object.entries(source.observation_windows).map(([windowSeconds, value]) => <div key={windowSeconds} className="rounded border border-white/10 bg-black/20 p-3">
            <p className="text-xs text-white/70">{windowSeconds}s sliding window · {fmt(value.query_count, 0)} queries</p>
            <p className="mt-1 text-sm text-cyan">{fmt(value.queries_per_second_window)} queries/s by configured window duration</p>
            <p className="text-[10px] text-white/40">Timestamp span rate: {fmt(value.queries_per_second_observed_span)} · span {fmt(value.observation_span_seconds)}s · duplicate timestamps {fmt(value.duplicate_timestamp_count, 0)}</p>
          </div>) : <p className="text-xs text-white/45">INSUFFICIENT_DATA · Query rates are unavailable until visible DNS questions arrive.</p>}
          <h3 className="pt-2 text-xs font-semibold uppercase tracking-wide text-white/55">Query timeline · observed one-minute buckets</h3>
          {timeline.length ? <div className="space-y-1">{timeline.slice(-12).map((bucket) => <div key={bucket.minute_epoch} className="flex items-center gap-2 text-[10px]">
            <span className="w-36 text-white/45">{time(bucket.minute_epoch * 1000)}</span><div className="h-2 flex-1 rounded bg-white/5"><div className="h-2 rounded bg-cyan/70" style={{ width: `${Math.max(2, bucket.query_count / Math.max(...timeline.map((item) => item.query_count)) * 100)}%` }} /></div><span className="w-8 text-right text-cyan">{bucket.query_count}</span>
          </div>)}</div> : <p className="text-xs text-white/45">INSUFFICIENT_DATA</p>}
        </div>

        <div className="glass-card space-y-3 border border-white/10 p-4">
          <h2 className="text-sm font-semibold">DNS record type distribution</h2>
          {queryTypes.length ? <div className="grid grid-cols-2 gap-2">{queryTypes.map(([type, count]) => <Card key={type} label={qtypeName(type)} value={fmt(count, 0)} detail={`Query type code ${type}`} />)}</div>
            : <p className="text-xs text-white/45">INSUFFICIENT_DATA · No query type metadata is available.</p>}
          <p className="text-[11px] text-white/45">Type distribution entropy: {fmt(features.query_type_entropy_bits)} bits. TXT requests alone are not classified as malicious. Response codes are reported only when an actual DNS response is parsed.</p>
          <h3 className="pt-2 text-xs font-semibold uppercase tracking-wide text-white/55">Query and label lengths</h3>
          <p className="text-xs text-white/65">Query names: {fmt(features.query_length_distribution?.observed_count, 0)} · mean {fmt(features.query_length_distribution?.mean)} · max {fmt(features.query_length_distribution?.maximum)}</p>
          <p className="text-xs text-white/65">Labels: {fmt(features.label_length_distribution?.observed_count, 0)} · mean {fmt(features.label_length_distribution?.mean)} · max {fmt(features.label_length_distribution?.maximum)}</p>
        </div>
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Globe2 size={16} className="text-cyan" /> Domain entropy &amp; n-gram explorer</h2>
        {domains.length ? <div className="overflow-x-auto"><table className="w-full min-w-[840px] text-left text-xs">
          <thead className="text-[10px] uppercase tracking-wider text-white/45"><tr><th className="p-2">Observed name</th><th className="p-2">Source → resolver</th><th className="p-2">Queries</th><th className="p-2">Entropy</th><th className="p-2">Digit / vowel ratio</th><th className="p-2">N-grams</th><th className="p-2">Length / labels</th></tr></thead>
          <tbody>{domains.map((item, index) => <tr key={`${item.domain}-${item.source_ip}-${index}`} className="border-t border-white/5 text-white/70">
            <td className="max-w-64 break-all p-2 font-mono">{item.domain}</td><td className="p-2">{item.source_ip} → {item.resolver_ip}</td><td className="p-2">{item.query_count}</td>
            <td className="p-2">{fmt(item.features.character_entropy_bits)} bits</td><td className="p-2">{fmt(item.features.digit_ratio)} / {fmt(item.features.vowel_ratio)}</td>
            <td className="max-w-56 break-all p-2 font-mono text-[10px]">{JSON.stringify(item.features.configured_ngram_frequencies)}</td>
            <td className="p-2">{item.features.domain_length} / {item.features.label_count}</td>
          </tr>)}</tbody>
        </table></div> : <p className="text-xs text-white/45">INSUFFICIENT_DATA · No normalized domains are retained in this source window.</p>}
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <div className="glass-card space-y-3 border border-white/10 p-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><ShieldAlert size={16} className="text-cyan" /> Historical capture analysis</h2>
          <p className="text-xs text-white/50">Runs only after an explicit action on a completed Feature 1 capture with retained packet metadata.</p>
          <div className="flex gap-2"><select value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} disabled={!captures.length || analyzing} className="min-w-0 flex-1 rounded border border-white/15 bg-slate-900 px-2 py-2 text-xs text-white">
            {!captures.length && <option value="">No completed capture with retained metadata</option>}
            {captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.packet_metadata_count} packet records</option>)}
          </select><button type="button" onClick={() => void analyzeCapture()} disabled={!selectedCapture || analyzing} className="rounded bg-cyan px-3 py-2 text-xs font-semibold text-black disabled:opacity-40">{analyzing ? 'Analyzing…' : 'Analyze capture'}</button></div>
          <p className="text-[10px] text-white/40">Source is recorded as HISTORICAL_CAPTURE. Older metadata without DNS fields remains insufficient; it is not reconstructed or guessed.</p>
        </div>
        <div className="glass-card space-y-3 border border-white/10 p-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Activity size={16} className="text-cyan" /> Source → domain observations</h2>
          {source?.source_to_domain_samples?.length ? <div className="max-h-72 space-y-2 overflow-auto">{source.source_to_domain_samples.slice(0, 30).map((item, index) => <div key={`${item.timestamp}-${index}`} className="rounded border border-white/10 bg-black/20 p-2 text-[10px]">
            <p className="break-all font-mono text-cyan">{item.domain || item.original_name || item.reason || item.query_name_status}</p>
            <p className="mt-1 text-white/45">{item.source_ip || 'Unknown source'} → {item.resolver_ip || 'Unknown resolver'} · {item.transport_protocol || 'transport unavailable'} · {time(item.timestamp)}</p>
            <p className="text-white/40">{item.message_type} · {item.query_name_status} · flow {item.flow_id || 'unavailable'} · capture {item.capture_id || 'unavailable'}</p>
          </div>)}</div> : <p className="text-xs text-white/45">WAITING_FOR_DNS_TRAFFIC</p>}
        </div>
      </section>

      {isAdmin && <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center justify-between gap-2"><h2 className="text-sm font-semibold">Administrator configuration</h2><span className="text-[10px] text-white/45">Access: {configurationAccess.toUpperCase()} · state: {configuration?.state || status?.configuration_state || 'UNCONFIGURED'}</span></div>
        {configurationAccess === 'forbidden' && <p className="text-xs text-rose-200">The backend denied administrator configuration access (HTTP 403). Your current session is not authorized; no role checks are bypassed.</p>}
        {configurationAccess === 'unauthenticated' && <p className="text-xs text-rose-200">Your session is not authenticated. Sign in again to view administrator settings.</p>}
        {draft.stale && <p className="text-xs text-amber-200">A newer saved configuration exists. Your unsaved text remains intact; reset to load the server version.</p>}
        <p className="text-xs text-white/50">Configure only thresholds approved by your administrator. There are no operational thresholds by default. Required keys include enabled, dga_enabled, tunnelling_enabled, observation_windows_seconds, minimum_dns_queries, ngram_sizes, deduplication_scope, metrics_publish_interval_packets, alert_cooldown_seconds, maximum_retained_observations, maximum_retained_alerts, and severity values. The backend defaults the optional query_anomaly_enabled switch to false when omitted. Include explicit threshold fields for every enabled detector.</p>
        <form onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="dns" />
          <textarea value={draft.text} onChange={(event) => dispatchDraft({ type: 'edit', value: event.target.value })} rows={17} spellCheck="false" aria-label="DNS administrator configuration JSON" className="w-full rounded-lg border border-white/15 bg-[#050a12] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50" placeholder="Enter the complete configuration JSON. Thresholds are intentionally not prefilled." />
          {formErrors.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-400/30 bg-rose-500/10 p-3">{formErrors.map((error, index) => <p key={`${error.path}-${index}`} className="text-xs text-rose-100"><span className="font-mono">{error.path}:</span> {error.message}</p>)}</div>}
          <div className="flex gap-2"><button type="submit" disabled={saving || configurationAccess !== 'admin'} className="rounded bg-cyan px-4 py-2 text-xs font-semibold text-black disabled:opacity-40">{saving ? 'Saving…' : 'Save configuration'}</button><button type="button" onClick={resetDraft} disabled={!configuration?.configuration} className="rounded border border-white/15 px-4 py-2 text-xs text-white/70 disabled:opacity-40">Reset draft</button></div>
        </form>
      </section>}
      {!isAdmin && <section className="glass-card border border-white/10 p-4"><h2 className="text-sm font-semibold">Administrator configuration</h2><p className="mt-2 text-xs text-white/50">Access: ANALYST · configuration changes are restricted to administrators.</p></section>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><AlertTriangle size={16} className="text-cyan" /> Evidence-backed detection history</h2>
        {history.length ? <div className="space-y-2">{history.map((alert) => <button key={alert.alert_id} type="button" onClick={() => void openAlertEvidence(alert)} className="flex w-full flex-wrap items-center justify-between gap-2 rounded border border-white/10 bg-black/20 p-3 text-left hover:border-cyan/30">
          <div><p className="text-xs font-semibold text-cyan">{alert.threat_class} · {alert.severity}</p><p className="mt-1 break-all font-mono text-[11px] text-white/75">{alert.observed_domain}</p><p className="mt-1 text-[10px] text-white/40">{alert.source_ip} → {alert.resolver_destination_ip} · {alert.source_type} · {time(alert.timestamp)}</p></div>
          <div className="text-right text-[10px] text-white/45"><p>Heuristic evidence coverage: {fmt(Number(alert.confidence_score) * 100, 1)}%</p><p>Flows: {alert.flow_references_total}</p><p>{alert.capture_id || alert.source_run_id}</p></div>
        </button>)}</div> : <p className="text-xs text-white/45">No retained DNS detection alerts. This is not a simulated alert feed.</p>}
      </section>

      {selectedAlert && <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" onClick={() => setSelectedAlert(null)}>
        <div className="max-h-[85vh] w-full max-w-4xl overflow-auto rounded-xl border border-cyan/30 bg-[#07101d] p-4" onClick={(event) => event.stopPropagation()}>
          <div className="flex justify-between gap-3"><div><p className="text-xs uppercase text-cyan">{selectedAlert.threat_class} · {selectedAlert.severity}</p><h3 className="mt-1 break-all font-mono text-sm">{selectedAlert.observed_domain}</h3></div><button type="button" onClick={() => setSelectedAlert(null)} className="text-xs text-white/60">Close</button></div>
          <p className="mt-2 text-[10px] text-white/40">{selectedAlert.confidence_interpretation}</p>
          <pre className="mt-3 overflow-auto rounded bg-black/40 p-3 text-[10px] text-white/70">{JSON.stringify(selectedAlert, null, 2)}</pre>
        </div>
      </div>}
    </main>
  </AppShell>;
}
