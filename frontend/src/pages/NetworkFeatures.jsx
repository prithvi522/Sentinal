import { useCallback, useEffect, useState } from 'react';
import { Activity, RefreshCw, Waypoints } from 'lucide-react';
import { Link } from 'react-router-dom';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { ROUTES } from '../lib/routes';

const number = (value, digits = 2) => value === null || value === undefined ? '-' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const bytes = (value) => {
  if (value === null || value === undefined) return 'Unavailable';
  const amount = Number(value);
  if (amount < 1024) return `${amount} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let scaled = amount / 1024;
  let unit = units[0];
  for (let i = 1; scaled >= 1024 && i < units.length; i += 1) { scaled /= 1024; unit = units[i]; }
  return `${scaled.toFixed(scaled >= 10 ? 1 : 2)} ${unit}`;
};
const timestamp = (value) => value ? new Date(value).toLocaleString() : '-';
const ACTIVE = new Set(['QUEUED', 'PROCESSING', 'STARTING', 'WAITING_FOR_TRAFFIC', 'RECEIVING', 'LIVE', 'DEGRADED']);

function Metric({ label, value, note }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-words text-sm font-semibold text-cyan">{value}</p>
    {note && <p className="mt-1 text-[10px] text-white/40">{note}</p>}
  </div>;
}

export default function NetworkFeatures() {
  const { user } = useAuth();
  const [captures, setCaptures] = useState([]);
  const [liveSessions, setLiveSessions] = useState([]);
  const [sourceType, setSourceType] = useState('OFFLINE_REPLAY');
  const [latestCapture, setLatestCapture] = useState(null);
  const [captureId, setCaptureId] = useState('');
  const [data, setData] = useState(null);
  const [page, setPage] = useState(1);
  const [refreshKey, setRefreshKey] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [protectedConfig, setProtectedConfig] = useState(null);
  const [configNotice, setConfigNotice] = useState('');
  const [classificationStatus, setClassificationStatus] = useState('');
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [cidrsText, setCidrsText] = useState('');
  const [savingCidrs, setSavingCidrs] = useState(false);

  useEffect(() => {
    let disposed = false;
    api.get('/unidirectional/captures/health').then(({ data: health }) => {
      if (!disposed) setClassificationStatus(health.direction_classification_status || 'unavailable');
    }).catch(() => {
      if (!disposed) setClassificationStatus('unavailable');
    });
    api.get('/unidirectional/configuration').then(({ data: response }) => {
      if (!disposed) {
        setProtectedConfig(response);
        setCidrsText(JSON.stringify(response.configured_cidrs || [], null, 2));
        setConfigurationAccess('admin');
        setConfigNotice('');
      }
    }).catch((requestError) => {
      if (!disposed) {
        setProtectedConfig(null);
        const status = requestError?.response?.status;
        setConfigurationAccess(status === 403 ? 'forbidden' : status === 401 ? 'unauthenticated' : status === 404 ? 'not_found' : 'unavailable');
        setConfigNotice(status === 403
          ? `HTTP 403 Forbidden: your current role (${user?.role || 'unknown'}) cannot view protected CIDRs. An administrator must configure them.`
          : status === 401
            ? 'HTTP 401 Unauthorized: sign in again to access configuration status.'
            : status === 404
              ? 'HTTP 404: the protected network configuration endpoint was not found in this backend version.'
              : (requestError?.response?.data?.detail || 'Protected network configuration service is unavailable.'));
      }
    });
    return () => { disposed = true; };
  }, [user?.role]);

  async function saveProtectedNetworks(event) {
    event.preventDefault();
    setSavingCidrs(true);
    setConfigNotice('');
    try {
      const cidrs = JSON.parse(cidrsText);
      if (!Array.isArray(cidrs) || cidrs.some((item) => typeof item !== 'string')) {
        throw new Error('Enter a JSON array of CIDR strings, or [] to disable direction classification.');
      }
      const { data: response } = await api.put('/unidirectional/configuration', { cidrs });
      setProtectedConfig(response);
      setCidrsText(JSON.stringify(response.configured_cidrs || [], null, 2));
      setConfigNotice(response.configured
        ? `Protected network CIDRs saved (${response.network_count} validated network${response.network_count === 1 ? '' : 's'}).`
        : 'Configuration saved with no CIDRs; packet direction remains UNKNOWN.');
      setClassificationStatus(response.direction_classification_status);
    } catch (requestError) {
      const status = requestError?.response?.status;
      const detail = requestError?.response?.data?.detail;
      if (status === 403) setConfigurationAccess('forbidden');
      const validation = Array.isArray(detail)
        ? detail.map((item) => item.msg || item.message || String(item)).join(' · ')
        : typeof detail === 'string' ? detail : requestError.message;
      setConfigNotice(status === 403
        ? `HTTP 403 Forbidden: your current role (${user?.role || 'unknown'}) cannot update protected CIDRs.`
        : status === 404
          ? 'HTTP 404: the protected network configuration endpoint was not found.'
          : validation || 'Protected network configuration could not be saved.');
    } finally {
      setSavingCidrs(false);
    }
  }

  const loadCaptures = useCallback(async () => {
    const [captureResult, liveResult] = await Promise.allSettled([
      api.get('/unidirectional/captures?limit=100'),
      api.get('/unidirectional/live/sessions?limit=100'),
    ]);
    const completed = captureResult.status === 'fulfilled'
      ? (captureResult.value.data.items || []).filter((item) => item.status === 'COMPLETED')
      : [];
    const sessions = liveResult.status === 'fulfilled' ? (liveResult.value.data.items || []) : [];
    setLatestCapture(captureResult.status === 'fulfilled' ? (captureResult.value.data.items || [])[0] || null : null);
    setCaptures(completed);
    setLiveSessions(sessions);
    setPage(1);
    setCaptureId((current) => {
      const available = sourceType === 'LIVE_CAPTURE' ? sessions.map((item) => item.capture_session_id) : completed.map((item) => item.capture_id);
      if (available.includes(current)) return current;
      return available[0] || '';
    });
    const errors = [];
    if (captureResult.status === 'rejected') errors.push('Offline capture history is unavailable.');
    if (liveResult.status === 'rejected') errors.push('Live capture session history is unavailable.');
    setError(errors.join(' '));
    setLoading(false);
  }, [sourceType]);

  useEffect(() => { void loadCaptures(); }, [loadCaptures]);

  useEffect(() => {
    if (!captureId) { setData(null); return undefined; }
    let disposed = false;
    let timer;
    setData(null);
    const refresh = async () => {
      try {
        const endpoint = sourceType === 'LIVE_CAPTURE'
          ? `/unidirectional/live/sessions/${captureId}/features`
          : `/unidirectional/captures/${captureId}/features`;
        const { data: response } = await api.get(endpoint, { params: { page, page_size: 20 } });
        if (disposed) return;
        setData(response);
        setError('');
        if (ACTIVE.has(response.capture_status)) timer = window.setTimeout(refresh, 1200);
      } catch (requestError) {
        if (disposed) return;
        setError(requestError?.response?.data?.detail || 'Feature records are unavailable.');
      }
    };
    void refresh();
    return () => { disposed = true; window.clearTimeout(timer); };
  }, [captureId, page, refreshKey, sourceType]);

  const selected = sourceType === 'LIVE_CAPTURE'
    ? liveSessions.find((item) => item.capture_session_id === captureId)
    : captures.find((item) => item.capture_id === captureId);
  const records = data?.items || [];
  return <AppShell>
    <main className="space-y-5">
      <header className="glass-card border border-cyan/25 p-5">
        <p className="text-xs uppercase tracking-[.28em] text-white/45">FEATURE 2</p>
        <h1 className="mt-2 font-display text-3xl text-cyan md:text-4xl">Network Feature Extraction</h1>
        <p className="mt-2 max-w-3xl text-sm text-white/60">Incremental, payload-free flow and sliding-window measurements from observed PCAP packets. These records contain features only; threat detection is a separate module.</p>
      </header>

      {error && <div role="status" className="rounded-xl border border-warning/30 bg-warning/10 p-3 text-sm text-warning">{error}</div>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-lg text-white">Protected network configuration</h2>
          {protectedConfig && <span className={`rounded border px-2 py-1 text-[10px] uppercase tracking-wider ${protectedConfig.configuration_valid && protectedConfig.configured ? 'border-emerald-400/25 bg-emerald-400/5 text-emerald-200' : 'border-warning/25 bg-warning/5 text-warning'}`}>
            {protectedConfig.direction_classification_status}
          </span>}
        </div>
        {configNotice && <p className="text-xs text-white/55">{configNotice}</p>}
        <div className="grid grid-cols-2 gap-2 md:grid-cols-3">
          <Metric label="Administrator access" value={configurationAccess === 'admin' ? 'GRANTED' : configurationAccess === 'forbidden' ? 'DENIED (403)' : configurationAccess === 'unauthenticated' ? 'SIGN IN REQUIRED' : configurationAccess === 'not_found' ? 'ENDPOINT NOT FOUND' : configurationAccess.toUpperCase()} note={`Authenticated role: ${user?.role || 'unavailable'}`} />
          <Metric label="Protected network status" value={protectedConfig ? (protectedConfig.configured ? protectedConfig.direction_classification_status.toUpperCase() : 'UNCONFIGURED') : classificationStatus.toUpperCase() || 'LOADING'} note="Direction remains UNKNOWN until valid CIDRs are configured." />
        </div>
        {!protectedConfig && <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
          <Metric label="Validity" value={!classificationStatus ? 'Loading' : classificationStatus === 'invalid' ? 'Invalid' : classificationStatus === 'unavailable' ? 'Unavailable' : 'Valid'} />
          <Metric label="Classification" value={classificationStatus || 'Loading'} />
        </div>}
        {protectedConfig && <>
          <div className="grid grid-cols-2 gap-2 md:grid-cols-3 xl:grid-cols-6">
            <Metric label="Validity" value={protectedConfig.configuration_valid ? 'Valid' : 'Invalid'} />
            <Metric label="Configured networks" value={number(protectedConfig.network_count, 0)} note={`${number(protectedConfig.configured_entry_count, 0)} CIDR entries`} />
            <Metric label="Classification" value={protectedConfig.direction_classification_status} />
            <Metric label="IPv4" value={protectedConfig.ipv4_supported ? 'Supported' : 'Unavailable'} note={protectedConfig.ipv4_configured ? 'CIDR configured' : 'No IPv4 CIDR'} />
            <Metric label="IPv6" value={protectedConfig.ipv6_supported ? 'Supported' : 'Unavailable'} note={protectedConfig.ipv6_configured ? 'CIDR configured' : 'No IPv6 CIDR'} />
            <Metric label="Setting source" value={protectedConfig.source} />
          </div>
          <div className="rounded border border-white/10 bg-black/20 p-3">
            <p className="text-[10px] uppercase tracking-wider text-white/45">Configured CIDRs</p>
            <p className="mt-1 break-all font-mono text-xs text-white/75">{protectedConfig.configured_cidrs.length ? protectedConfig.configured_cidrs.join(', ') : 'None configured; packet direction remains UNKNOWN.'}</p>
          </div>
          {protectedConfig.errors?.length > 0 && <div role="alert" className="space-y-1 text-xs text-warning">{protectedConfig.errors.map((item) => <p key={item}>{item}</p>)}</div>}
        </>}
        {configurationAccess === 'admin' && <form onSubmit={saveProtectedNetworks} className="space-y-2 rounded border border-white/10 bg-black/15 p-3">
          <label className="block text-xs text-white/55" htmlFor="protected-cidrs-json">Administrator protected CIDRs (IPv4 and IPv6 JSON array)</label>
          <textarea id="protected-cidrs-json" aria-label="Protected network CIDR configuration" value={cidrsText} onChange={(event) => setCidrsText(event.target.value)} spellCheck="false" rows={4} className="w-full rounded border border-white/15 bg-[#050b14] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50" placeholder="Enter the CIDR values approved for this sensor as a JSON array." />
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" disabled={savingCidrs} className="rounded bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-40">{savingCidrs ? 'Validating and saving…' : 'Validate and save CIDRs'}</button>
            <span className="text-[10px] text-white/35">No network ranges are prefilled. Use [] to explicitly leave direction unconfigured.</span>
          </div>
        </form>}
      </section>

      <section className="glass-card flex flex-col gap-3 border border-white/10 p-4 sm:flex-row sm:items-end sm:justify-between">
        <label className="min-w-0 text-xs text-white/55">Source
          <select value={sourceType} onChange={(event) => {
            const next = event.target.value;
            setSourceType(next);
            setCaptureId(next === 'LIVE_CAPTURE' ? (liveSessions[0]?.capture_session_id || '') : (captures[0]?.capture_id || ''));
            setPage(1);
          }} className="mt-1 block w-full rounded border border-white/20 bg-[#08101d] px-3 py-2 text-sm text-white">
            <option value="OFFLINE_REPLAY">Completed PCAP / PCAPNG · offline replay</option>
            <option value="LIVE_CAPTURE">Live capture sessions</option>
          </select>
        </label>
        <label className="min-w-0 flex-1 text-xs text-white/55">Capture
          <select value={captureId} onChange={(event) => { setCaptureId(event.target.value); setPage(1); }} className="mt-1 block w-full rounded border border-white/20 bg-[#08101d] px-3 py-2 text-sm text-white">
            <option value="">{sourceType === 'LIVE_CAPTURE' ? 'Select a saved live session' : 'Select a completed PCAP capture'}</option>
            {sourceType === 'LIVE_CAPTURE'
              ? liveSessions.map((item) => <option key={item.capture_session_id} value={item.capture_session_id}>{item.interface_name} | {item.status} | {number(item.packets_received, 0)} packets</option>)
              : captures.map((item) => <option key={item.capture_id} value={item.capture_id}>{item.file_name} | {number(item.packet_count, 0)} packets | {number(item.flow_count, 0)} flows</option>)}
          </select>
        </label>
        <button type="button" onClick={() => { void loadCaptures(); setRefreshKey((value) => value + 1); }} className="inline-flex items-center justify-center gap-2 rounded border border-cyan/30 px-3 py-2 text-sm text-cyan hover:bg-cyan/10"><RefreshCw size={15} /> Refresh captures</button>
      </section>

      {captureId && <section className="glass-card flex flex-wrap items-center justify-between gap-3 border border-white/10 p-4 text-xs text-white/55">
        <span>{sourceType === 'LIVE_CAPTURE' ? (selected?.interface_name || 'Live interface') : (selected?.file_name || captureId)} | status <strong className="text-cyan">{data?.capture_status || selected?.status || 'loading'}</strong></span>
        <span>Source <strong className="text-cyan">{data?.source_provenance || sourceType}</strong> | class {data?.observation_classification || (sourceType === 'LIVE_CAPTURE' ? 'LIVE_CAPTURE' : 'HISTORICAL')} | ID {captureId}</span>
        {sourceType === 'OFFLINE_REPLAY' && <span>Schema {data?.feature_schema_version || '-'} | {number(data?.window_seconds, 1)} second window | max {number(data?.window_packet_limit, 0)} window packets | publish every {number(data?.publish_interval_packets, 0)} packets</span>}
        {sourceType === 'LIVE_CAPTURE' && <span>Received {number(data?.packets_received ?? selected?.packets_received, 0)} packets / {bytes(data?.bytes_received ?? selected?.bytes_received)} | processed {number(data?.packets_processed ?? selected?.packets_processed, 0)}</span>}
        <span>{number(data?.retained_feature_count ?? data?.total_items, 0)} Feature 2 records retained{sourceType === 'OFFLINE_REPLAY' ? ` of ${number(data?.total_flow_count, 0)} flows | state cap ${number(data?.feature_state_limit, 0)}` : ''}</span>
        {sourceType === 'OFFLINE_REPLAY' && <span>Source origin: {data?.source_origin_status || 'NOT_RECORDED'}; stored metadata identifies completed PCAP input, not the original acquisition method.</span>}
        {data?.records_truncated && <span className="rounded border border-warning/25 bg-warning/5 px-2 py-1 text-warning">Feature record retention/state cap reached; omitted flows are not represented.</span>}
        {data?.truncated && <span className="rounded border border-warning/25 bg-warning/5 px-2 py-1 text-warning">Live Feature 2 record retention cap reached; omitted flows are not represented.</span>}
      </section>}

      {sourceType === 'LIVE_CAPTURE' && data?.source_type === 'LIVE_CAPTURE' && <section className="glass-card border border-cyan/15 p-3 text-xs text-white/55">
        <p>LIVE_CAPTURE provenance is assigned by the passive capture pipeline. Packet rates below use packet capture timestamps; the sensor’s processing throughput is a separate measurement.</p>
      </section>}

      {data?.capture_statistics && <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-lg text-white">Observed capture statistics</h2>
          <span className="text-[10px] text-white/45">Features from {data.feature_source === 'retained_packet_metadata' ? 'retained Feature 1 packet metadata' : data.feature_source === 'pcap_parser_stream' ? 'PCAP parser stream' : 'unavailable'} | {data.feature_data_complete ? 'complete packet metadata' : `processed ${number(data.feature_packets_processed, 0)} of ${number(data.capture_statistics.packet_count, 0)} packets`}</span>
        </div>
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
          <Metric label="Packets" value={number(data.capture_statistics.packet_count, 0)} />
          <Metric label="Bytes" value={bytes(data.capture_statistics.byte_count)} />
          <Metric label="Average packet size" value={bytes(data.capture_statistics.average_packet_size_bytes)} />
          <Metric label="Flows" value={number(data.capture_statistics.flow_count, 0)} />
        </div>
        <div className="rounded border border-white/10 bg-black/20 p-3">
          <p className="text-[10px] uppercase tracking-wider text-white/45">Observed protocol packet counts</p>
          <p className="mt-1 text-xs text-white/75">{Object.entries(data.capture_statistics.protocol_distribution || {}).map(([protocol, count]) => `${protocol}: ${number(count, 0)}`).join(' | ') || 'Unavailable'}</p>
        </div>
        {data.capture_statistics.packet_metadata_truncated && <p className="text-xs text-warning">Feature calculations use only the retained {number(data.capture_statistics.packet_metadata_count, 0)} packet metadata records; the original capture has more packets.</p>}
      </section>}

      {captureId && <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-lg text-white">Capture directional totals</h2>
          {data?.directional_statistics && <span className="text-[10px] text-white/45">Classification {data.directional_statistics.classification_status} | {number(data.directional_statistics.window_seconds, 1)} second window</span>}
        </div>
        {data?.directional_statistics ? <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-5">
          {['INBOUND', 'OUTBOUND', 'INTERNAL', 'EXTERNAL', 'UNKNOWN'].map((direction) => {
            const cumulative = data.directional_statistics.cumulative?.[direction] || {};
            const currentWindow = data.directional_statistics.window?.[direction] || {};
            return <Metric key={direction} label={direction} value={`${number(cumulative.packets, 0)} packets | ${bytes(cumulative.bytes)}`} note={`Current window: ${number(currentWindow.packets, 0)} packets | ${bytes(currentWindow.bytes)}`} />;
          })}
        </div> : <p className="text-xs text-white/50">{sourceType === 'LIVE_CAPTURE'
          ? 'Capture-wide directional totals are not persisted for live sessions; each retained flow below includes its observed direction and byte buckets.'
          : (ACTIVE.has(data?.capture_status || selected?.status) ? 'Directional totals are being collected.' : 'No directional totals were recorded for this capture.')}</p>}
      </section>}

      {!captureId && !loading && <section className="glass-card space-y-2 rounded-xl border border-dashed border-white/15 p-10 text-center text-sm text-white/55">
        {sourceType === 'LIVE_CAPTURE' ? <>
          <p>No saved live capture sessions are available for Feature 2.</p>
          <p>Start an approved passive session from the existing live sensor controls. Offline PCAP replay is never labeled as live.</p>
          <Link to={ROUTES.unidirectionalConsole} className="inline-flex rounded border border-cyan/30 px-3 py-2 text-cyan hover:bg-cyan/10">Open live sensor controls</Link>
        </> : <>
        <p>No successfully completed captures are available for Feature 2.</p>
        {latestCapture && <p>Latest retained capture: {latestCapture.file_name} — {latestCapture.status} ({number(latestCapture.packet_count, 0)} packets). Cancelled, failed, and in-progress captures cannot be selected.</p>}
        <Link to={ROUTES.feature1} className="inline-flex rounded border border-cyan/30 px-3 py-2 text-cyan hover:bg-cyan/10">Upload and complete a capture</Link>
        </>}
      </section>}

      {records.length > 0 && <>
        <div className="flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-display text-xl text-white">Directional flow features</h2><span className="text-xs text-white/40">Page {data.page} / {Math.max(data.total_pages, 1)}</span></div>
        <div className="space-y-4">
          {records.map((record) => {
            const groups = record.feature_groups || {};
            const traffic = groups.traffic_volume || {};
            const cumulative = traffic.cumulative || {};
            const window = traffic.window || {};
            const timing = groups.timing || {};
            const tcp = groups.tcp || {};
            const dns = groups.dns || {};
            const encrypted = groups.encrypted_transport || {};
            const source = groups.source_behavior || {};
            const direction = groups.directional_volume || {};
            const sizes = groups.packet_size || {};
            const flow = record.flow || {};
            const durationAvailable = cumulative.duration_available
              ?? (Number(cumulative.packet_count) >= 2 && cumulative.duration_seconds !== null && cumulative.duration_seconds !== undefined);
            const directionByteCounts = direction.byte_counts || {};
            const directionByteSummary = ['INBOUND', 'OUTBOUND', 'INTERNAL', 'EXTERNAL', 'UNKNOWN']
              .map((name) => `${name} ${bytes(directionByteCounts[name])}`).join(' | ');
            return <article key={record.feature_id} className="glass-card border border-cyan/15 p-4">
              <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-start">
                <div className="min-w-0"><h3 className="break-all font-semibold text-cyan">{flow.protocol} {flow.source_ip}:{flow.source_port || '-'} -&gt; {flow.destination_ip}:{flow.destination_port || '-'}</h3><p className="mt-1 break-all font-mono text-[10px] text-white/35">Flow {record.flow_id}</p><p className="mt-1 text-[11px] text-white/45">Observed {timestamp(record.first_observation)} to {timestamp(record.last_observation)} | snapshot {timestamp(record.timestamp)}</p><p className="mt-1 text-[10px] text-white/35">Source {record.source_provenance || data?.source_provenance || sourceType} · {record.observation_classification || data?.observation_classification || 'HISTORICAL'} · Direction classification {record.direction_classification_status || data?.directional_statistics?.classification_status || 'UNAVAILABLE'}</p></div>
                <span className="inline-flex shrink-0 items-center gap-1 rounded border border-white/10 px-2 py-1 text-[10px] text-white/55"><Waypoints size={12} /> {flow.direction || 'Direction unknown'}</span>
              </div>
              <div className="mt-4 grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-6">
                <Metric label="Packets / bytes" value={`${number(cumulative.packet_count, 0)} / ${bytes(cumulative.byte_count)}`} />
                <Metric label="Flow duration" value={durationAvailable ? `${number(cumulative.duration_seconds, 4)}s` : 'UNAVAILABLE'} note={durationAvailable ? 'Observed packet capture timestamp span' : cumulative.duration_unavailable_reason || 'At least two valid packet capture timestamps are required.'} />
                <Metric label="Cumulative rate" value={cumulative.rate_available ? `${number(cumulative.packets_per_second)} pps` : 'UNAVAILABLE'} note={cumulative.rate_available ? `${number(cumulative.bytes_per_second)} B/s` : cumulative.rate_unavailable_reason || 'Insufficient capture-time span.'} />
                <Metric label="Window rate" value={window.rate_available ? `${number(window.packets_per_second)} pps` : 'UNAVAILABLE'} note={window.rate_available ? `${number(window.bytes_per_second)} B/s over ${number(window.duration_seconds, 4)}s` : window.rate_unavailable_reason || 'Insufficient timestamped packets in the time window.'} />
                <Metric label="Inter-arrival" value={timing.cumulative_interarrival?.available ? `${number(timing.cumulative_interarrival.mean_seconds, 4)}s mean` : 'UNAVAILABLE'} note={timing.cumulative_interarrival?.available ? `${number(timing.cumulative_interarrival.stddev_seconds, 4)}s deviation` : timing.cumulative_interarrival?.unavailable_reason || 'Requires at least two ordered packet timestamps.'} />
                <Metric label="TCP flags" value={`SYN ${number(tcp.syn_count, 0)} | ratio ${number(tcp.syn_ratio)}`} note={JSON.stringify(tcp.flags_observed || {})} />
                <Metric label="Source behavior" value={`H ${number(source.source_ip_entropy_bits)} bits`} note={`${number(source.window_unique_destination_hosts, 0)} hosts | ${number(source.window_unique_destination_ports, 0)} ports`} />
                <Metric label="Packet sizes" value={`${bytes(sizes.minimum_bytes)} to ${bytes(sizes.maximum_bytes)}`} note={`mean ${bytes(sizes.mean_bytes)}`} />
                <Metric label="DNS metadata" value={dns.available ? `${number(dns.query_count, 0)} queries` : 'NOT OBSERVED'} note={dns.unavailable_reason || `Name samples ${dns.name_samples?.length || 0}`} />
                <Metric label="TLS / QUIC metadata" value={encrypted.metadata_available ? 'AVAILABLE' : 'NOT OBSERVED'} note={encrypted.unavailable_reason || JSON.stringify(encrypted.metadata)} />
                <Metric label={`Direction bytes · ${direction.available ? (direction.direction || flow.direction || 'CLASSIFIED') : 'UNKNOWN'}`} value={directionByteSummary || 'UNAVAILABLE'} note={direction.unavailable_reason || `Out/in ratio ${number(direction.outbound_inbound_ratio)}`} />
              </div>
              {dns.name_samples?.length > 0 && <div className="mt-3 rounded border border-white/10 bg-black/20 p-3"><p className="text-[10px] uppercase tracking-wider text-white/45">Observed DNS query names</p><div className="mt-2 flex flex-wrap gap-2">{dns.name_samples.slice(0, 10).map((query, index) => <span key={`${query.name}-${index}`} className="rounded bg-white/5 px-2 py-1 font-mono text-[10px] text-white/70" title={`length ${query.query_length}; entropy ${query.label_entropy}; qtype ${query.qtype}`}>{query.name}</span>)}</div></div>}
            </article>;
          })}
        </div>
        <div className="flex justify-end gap-2"><button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded border border-white/15 px-3 py-2 text-xs text-white/70 disabled:opacity-35">Previous</button><button type="button" disabled={page >= data.total_pages} onClick={() => setPage((value) => value + 1)} className="rounded border border-white/15 px-3 py-2 text-xs text-white/70 disabled:opacity-35">Next</button></div>
      </>}
      {captureId && records.length === 0 && data && <section className="glass-card rounded-xl border border-dashed border-white/15 p-10 text-center text-sm text-white/50">{data.feature_unavailable_reason || 'No Feature 2 flow records are available for this capture.'}</section>}
      <p className="px-1 text-[11px] text-white/35">Measurements preserve observed packet direction and capture timestamps. TLS and QUIC payload decryption is disabled; missing handshake or protected-network fields remain unavailable.</p>
    </main>
  </AppShell>;
}
