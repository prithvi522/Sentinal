import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, Clock3, Database, RefreshCw, ShieldAlert } from 'lucide-react';
import AppShell from '../components/AppShell';
import DetectorThresholdGuide from '../components/DetectorThresholdGuide';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import {
  DdosConfigurationPayloadError,
  normalizeDdosConfiguration,
  parseMetricsPublishIntervalPackets,
} from '../lib/ddosConfiguration';

const SOURCE_TYPES = ['LIVE_SENSOR', 'PCAP_REPLAY', 'HISTORICAL_CAPTURE'];
const formatNumber = (value, digits = 2) => value === null || value === undefined || !Number.isFinite(Number(value))
  ? 'Unavailable'
  : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const formatBytes = (value) => {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return 'Unavailable';
  const amount = Number(value);
  if (amount < 1024) return `${formatNumber(amount, 0)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let scaled = amount / 1024;
  let unit = units[0];
  for (let index = 1; scaled >= 1024 && index < units.length; index += 1) { scaled /= 1024; unit = units[index]; }
  return `${formatNumber(scaled)} ${unit}`;
};
const formatTime = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';
function validationIssues(detail) {
  if (Array.isArray(detail)) {
    return detail.map((item) => {
      const location = Array.isArray(item?.loc) ? item.loc.filter((part) => part !== 'body') : [];
      const path = location.reduce((current, part) => typeof part === 'number'
        ? `${current}[${part}]`
        : `${current}${current ? '.' : ''}${part}`, '');
      return { path: path || 'configuration', message: item?.msg || item?.message || String(item) };
    });
  }
  if (Array.isArray(detail?.errors)) return validationIssues(detail.errors);
  if (typeof detail === 'string' && detail) return [{ path: 'configuration', message: detail }];
  return [];
}
function storedConfigurationIssues(errors) {
  if (!Array.isArray(errors)) return [];
  return errors.map((item) => {
    if (typeof item !== 'string') return validationIssues([item])[0];
    const fieldError = item.match(/^([a-zA-Z_][\w.]*):\s*(.*)$/);
    return fieldError
      ? { path: fieldError[1], message: fieldError[2] }
      : { path: 'configuration', message: item };
  });
}
function editableConfiguration(configuration) {
  if (!configuration) return '';
  const editable = { ...configuration };
  delete editable.metrics_publish_interval_packets;
  return JSON.stringify(editable, null, 2);
}

function Metric({ label, value, detail }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p>
    <p className="mt-1 break-words text-sm font-semibold text-cyan">{value}</p>
    {detail && <p className="mt-1 break-words text-[10px] text-white/40">{detail}</p>}
  </div>;
}

function Evidence({ alert }) {
  const items = alert?.evidence?.items || [];
  return <details className="mt-3 rounded border border-white/10 bg-black/20 p-3">
    <summary className="cursor-pointer text-xs text-cyan">Evidence and measured features</summary>
    <div className="mt-2 space-y-2">
      {items.map((item, index) => <div key={`${item.feature}-${index}`} className="grid gap-1 border-t border-white/5 pt-2 text-xs sm:grid-cols-4">
        <span className="text-white/55">{item.feature}</span>
        <span className="break-all text-white/80">Observed: {typeof item.observed_value === 'object' ? JSON.stringify(item.observed_value) : formatNumber(item.observed_value, 4)}</span>
        <span className="break-all text-white/55">Configured: {item.threshold === null || item.threshold === undefined ? 'Not applicable' : typeof item.threshold === 'object' ? JSON.stringify(item.threshold) : item.threshold}</span>
        <span className="text-white/45">Window: {item.time_window || 'Unavailable'}</span>
      </div>)}
      {items.length === 0 && <p className="text-xs text-white/45">No evidence measurements were retained for this alert.</p>}
      <p className="text-[10px] text-white/40">{alert?.evidence?.confidence_interpretation || 'Confidence is not available.'}</p>
      {!!alert?.flow_ids?.length && <details className="text-[10px] text-white/40"><summary className="cursor-pointer">{alert.flow_ids.length} contributing directional flows</summary><p className="mt-1 break-all">{alert.flow_ids.join(', ')}</p></details>}
      {!!alert?.evidence?.supporting_features?.length && <details className="text-[10px] text-white/40"><summary className="cursor-pointer">Aggregated observed measurements</summary><pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all">{JSON.stringify(alert.evidence.supporting_features, null, 2)}</pre></details>}
      {!!alert?.evidence?.feature_references?.length && <p className="break-all text-[10px] text-white/40">Feature references: {alert.evidence.feature_references.join(', ')}</p>}
    </div>
  </details>;
}

export default function DdosDetection() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [configurationEnvelope, setConfigurationEnvelope] = useState(null);
  const [configurationText, setConfigurationText] = useState('');
  const [metricsIntervalPackets, setMetricsIntervalPackets] = useState('');
  const [configurationAccess, setConfigurationAccess] = useState('loading');
  const [configurationState, setConfigurationState] = useState('LOADING');
  const [configurationValidationErrors, setConfigurationValidationErrors] = useState([]);
  const [history, setHistory] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [analysisResult, setAnalysisResult] = useState(null);
  const [sourceType, setSourceType] = useState('PCAP_REPLAY');
  const [windowSeconds, setWindowSeconds] = useState(1);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      const [statusResult, historyResult, captureResult] = await Promise.all([
        api.get('/unidirectional/ddos/status'),
        api.get('/unidirectional/ddos/history', { params: { limit: 100 } }),
        api.get('/unidirectional/captures', { params: { limit: 100 } }),
      ]);
      setStatus(statusResult.data);
      setHistory(historyResult.data.items || []);
      setCaptures((captureResult.data.items || []).filter((item) => item.status === 'COMPLETED'));
      setSelectedCapture((current) => current || (captureResult.data.items || []).find((item) => item.status === 'COMPLETED')?.capture_id || '');
      setError('');
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'DDoS status or history could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let disposed = false;
    async function loadConfiguration() {
      try {
        const { data } = await api.get('/unidirectional/ddos/configuration');
        if (!disposed) {
          setConfigurationAccess(isAdmin ? 'admin' : 'analyst');
          setConfigurationEnvelope(data);
          setConfigurationState(data.configuration_state || data.state || (data.configuration ? 'CONFIGURED' : data.configured ? 'INVALID' : 'UNCONFIGURED'));
          setConfigurationValidationErrors(storedConfigurationIssues(data.errors));
          setMetricsIntervalPackets(data.configuration?.metrics_publish_interval_packets === undefined
            ? ''
            : String(data.configuration.metrics_publish_interval_packets));
          setConfigurationText(editableConfiguration(data.configuration));
        }
      } catch (requestError) {
        if (!disposed) {
          const statusCode = requestError?.response?.status;
          if (statusCode === 422) {
            setConfigurationAccess('admin');
            setConfigurationState('INVALID');
            setConfigurationValidationErrors(validationIssues(requestError?.response?.data?.detail));
          } else {
            setConfigurationAccess(statusCode === 403 ? 'forbidden' : statusCode === 401 ? 'unauthenticated' : statusCode === 404 ? 'not_found' : 'unavailable');
          }
        }
      }
    }
    void loadConfiguration();
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 3000);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [isAdmin, refresh]);

  const selectedObservation = status?.latest_observations?.[sourceType];
  const selectedWindow = selectedObservation?.windows?.[`${windowSeconds}s`];
  const destinationMetrics = selectedWindow?.destination;
  const networkMetrics = selectedWindow?.network;
  const sourceMetrics = status?.source_metrics?.[sourceType] || {};
  const activeSources = status?.active_sources || [];
  const overallState = status?.status || (loading ? 'LOADING' : 'UNAVAILABLE');
  const currentCapture = useMemo(() => captures.find((item) => item.capture_id === selectedCapture), [captures, selectedCapture]);

  async function saveConfiguration(event) {
    event.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      let parsed;
      try {
        parsed = JSON.parse(configurationText);
      } catch (parseError) {
        setConfigurationValidationErrors([{ path: 'configuration', message: `Enter valid JSON: ${parseError.message}` }]);
        return;
      }
      let payload;
      try {
        const packetInterval = parseMetricsPublishIntervalPackets(metricsIntervalPackets);
        payload = normalizeDdosConfiguration(parsed, packetInterval);
      } catch (validationError) {
        if (!(validationError instanceof DdosConfigurationPayloadError)) throw validationError;
        setConfigurationValidationErrors([{ path: validationError.path, message: validationError.message }]);
        return;
      }
      const { data } = await api.put('/unidirectional/ddos/configuration', payload);
      setMetricsIntervalPackets(String(data.configuration.metrics_publish_interval_packets));
      setConfigurationText(editableConfiguration(data.configuration));
      setConfigurationState('CONFIGURED');
      setConfigurationValidationErrors([]);
      setNotice(`Configuration version ${data.configuration_version} saved. Detection remains idle until an explicit live capture or replay starts.`);
      try {
        const { data: persisted } = await api.get('/unidirectional/ddos/configuration');
        setConfigurationEnvelope(persisted);
        setConfigurationState(persisted.configuration_state || persisted.state || 'CONFIGURED');
        setMetricsIntervalPackets(persisted.configuration?.metrics_publish_interval_packets === undefined
          ? ''
          : String(persisted.configuration.metrics_publish_interval_packets));
        setConfigurationText(editableConfiguration(persisted.configuration));
        setConfigurationValidationErrors(storedConfigurationIssues(persisted.errors));
      } catch (reloadError) {
        setNotice(`Configuration saved as version ${data.configuration_version}, but the saved state could not be reloaded: ${reloadError?.response?.data?.detail || reloadError.message}`);
      }
      await refresh();
    } catch (requestError) {
      const statusCode = requestError?.response?.status;
      if (statusCode === 403) setConfigurationAccess('forbidden');
      const detail = requestError?.response?.data?.detail;
      if (statusCode === 422) {
        setConfigurationValidationErrors(validationIssues(detail));
        setError('');
      } else setError(statusCode === 403
        ? 'Read-only access. Contact your SentinelAI administrator to modify detector settings.'
        : statusCode === 404
          ? 'HTTP 404: the DDoS configuration endpoint was not found in this backend version.'
          : statusCode === 401
            ? 'HTTP 401 Unauthorized: sign in again before saving DDoS configuration.'
            : (typeof detail === 'string' ? detail : requestError.message) || 'Configuration could not be saved.');
    } finally {
      setSaving(false);
    }
  }

  async function analyzeCapture() {
    if (!selectedCapture) return;
    setAnalyzing(true);
    setError('');
    setAnalysisResult(null);
    try {
      const { data } = await api.post(`/unidirectional/ddos/captures/${selectedCapture}/analyze`);
      setAnalysisResult(data);
      await refresh();
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Historical capture analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  }

  return <AppShell>
    <main className="space-y-5">
      <header className="glass-card border border-cyan/25 p-5">
        <p className="text-xs uppercase tracking-[.28em] text-white/45">FEATURE 3</p>
        <h1 className="mt-2 font-display text-3xl text-cyan md:text-4xl">DDoS Detection Engine</h1>
        <p className="mt-2 max-w-4xl text-sm text-white/60">Incremental, passive indicators over Feature 2 packet metadata. Alerts retain source provenance and observed measurements. SYN-ACK absence, amplification ratios, and attacker intent are not inferred.</p>
      </header>

      {error && <div role="alert" className="rounded-lg border border-rose-400/25 bg-rose-400/5 p-3 text-sm text-rose-200">{error}</div>}
      {notice && <div role="status" className="rounded-lg border border-emerald-400/25 bg-emerald-400/5 p-3 text-sm text-emerald-200">{notice}</div>}

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-display text-xl text-white">Detection service health</h2></div>
          <button type="button" onClick={() => void refresh()} className="inline-flex items-center gap-2 rounded border border-cyan/30 px-3 py-2 text-xs text-cyan hover:bg-cyan/10"><RefreshCw size={14} /> Refresh</button>
        </div>
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-6">
          <Metric label="Service" value={overallState} detail={status?.errors?.[0] || 'No automatic worker startup'} />
          <Metric label="Configuration" value={status?.configured ? `Version ${status.configuration_version}` : 'UNCONFIGURED'} detail={status?.enabled_detectors?.join(', ') || 'No enabled detector thresholds'} />
          <Metric label="Protected CIDRs" value={status?.protected_network_configuration?.configured ? 'Configured' : 'UNCONFIGURED'} detail={status?.protected_network_configuration?.direction_classification_status || 'Unavailable'} />
          <Metric label="Active sources" value={activeSources.length ? activeSources.join(', ') : 'WAITING_FOR_TRAFFIC'} detail={`${formatNumber(status?.active_worker_count, 0)} DDoS worker`} />
          <Metric label="Event queue" value={`${formatNumber(status?.queue?.depth, 0)} / ${formatNumber(status?.queue?.capacity, 0)}`} detail={`Drops: ${formatNumber(sourceMetrics.queue_drops, 0)}`} />
          <Metric label="Last observed packet" value={formatTime(sourceMetrics.last_packet_timestamp)} detail={`${formatNumber(sourceMetrics.packets_processed, 0)} processed · ${formatNumber(sourceMetrics.feature_updates_consumed, 0)} Feature 2 updates`} />
        </div>
        {status?.errors?.length > 0 && <div role="status" className="space-y-1 text-xs text-amber-200">{status.errors.map((item, index) => <p key={`${item}-${index}`}>{item}</p>)}</div>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div><h2 className="font-display text-xl text-white">Observed traffic window</h2><p className="mt-1 text-xs text-white/45">Only actual LIVE_SENSOR, PCAP_REPLAY, or HISTORICAL_CAPTURE updates appear here.</p></div>
          <div className="flex flex-wrap gap-2">
            <select aria-label="Traffic source" value={sourceType} onChange={(event) => setSourceType(event.target.value)} className="rounded border border-white/20 bg-[#08101d] px-3 py-2 text-xs text-white">{SOURCE_TYPES.map((source) => <option key={source} value={source}>{source}</option>)}</select>
            <select aria-label="Observation window" value={windowSeconds} onChange={(event) => setWindowSeconds(Number(event.target.value))} className="rounded border border-white/20 bg-[#08101d] px-3 py-2 text-xs text-white">{(status?.observation_windows_seconds || [1, 5, 10, 60]).map((window) => <option key={window} value={window}>{window}s window</option>)}</select>
          </div>
        </div>
        {destinationMetrics ? <div className="grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-6">
          <Metric label="Capture-time packet rate" value={`${formatNumber(destinationMetrics.packets_per_second)} pps`} detail={`${formatNumber(destinationMetrics.packet_count, 0)} packets over ${formatNumber(destinationMetrics.observed_span_seconds, 4)}s`} />
          <Metric label="Observed byte rate" value={`${formatBytes(destinationMetrics.bytes_per_second)}/s`} detail={`${formatBytes(destinationMetrics.byte_count)} observed`} />
          <Metric label="TCP SYN" value={`${formatNumber(destinationMetrics.syn_packet_count, 0)} packets`} detail={`${formatNumber(destinationMetrics.syn_only_packet_count, 0)} SYN without ACK/FIN/RST/PSH/URG`} />
          <Metric label="UDP" value={`${formatNumber(destinationMetrics.udp_packets_per_second)} pps`} detail={`${formatBytes(destinationMetrics.udp_bytes_per_second)}/s`} />
          <Metric label="Source distribution" value={`${formatNumber(destinationMetrics.source_ip_entropy_bits)} bits`} detail={`${formatNumber(destinationMetrics.unique_source_ip_count, 0)} unique sources · top share ${destinationMetrics.top_source_contribution === null ? 'Unavailable' : `${formatNumber(destinationMetrics.top_source_contribution * 100)}%`}`} />
          <Metric label="Destination fan-in" value={`${formatNumber(destinationMetrics.unique_source_ip_count, 0)} sources`} detail={`${formatNumber(destinationMetrics.unique_flow_count, 0)} observed flows`} />
          <Metric label="Destination ports" value={Object.keys(destinationMetrics.destination_port_distribution || {}).length ? Object.entries(destinationMetrics.destination_port_distribution).map(([port, count]) => `${port}:${count}`).join(' · ') : 'Unavailable'} />
          <Metric label="Window state" value={destinationMetrics.available ? 'AVAILABLE' : 'INSUFFICIENT_DATA'} detail={destinationMetrics.unavailable_reason || `Observed through ${formatTime(destinationMetrics.window_end)}`} />
          <Metric label="Network source mix" value={`${formatNumber(networkMetrics?.unique_source_ip_count, 0)} sources`} detail={`Source entropy ${formatNumber(networkMetrics?.source_ip_entropy_bits)} bits`} />
          <Metric label="Latest destination" value={selectedObservation.destination_ip || 'Unavailable'} detail={`Direction ${selectedObservation.direction || 'UNKNOWN'} · ${formatTime(selectedObservation.timestamp)}`} />
        </div> : <div className="rounded border border-dashed border-white/15 p-6 text-center text-sm text-white/50">{status?.configured ? 'WAITING_FOR_TRAFFIC' : 'UNCONFIGURED'} · No Feature 2 packet update is available for this source.</div>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Database size={17} className="text-cyan" /><h2 className="font-display text-xl text-white">Historical capture analysis</h2></div>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <label className="min-w-0 flex-1 text-xs text-white/55">Completed Feature 1 capture
            <select value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} className="mt-1 block w-full rounded border border-white/20 bg-[#08101d] px-3 py-2 text-sm text-white">
              <option value="">Select a completed capture</option>
              {captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {formatNumber(capture.packet_count, 0)} packets · {formatNumber(capture.flow_count, 0)} flows</option>)}
            </select>
          </label>
          <button type="button" disabled={!selectedCapture || analyzing || !status?.configured || !status?.protected_network_configuration?.configured} onClick={() => void analyzeCapture()} className="inline-flex items-center justify-center gap-2 rounded border border-cyan/30 px-4 py-2 text-sm text-cyan hover:bg-cyan/10 disabled:cursor-not-allowed disabled:opacity-40"><ShieldAlert size={15} /> {analyzing ? 'Analyzing retained metadata…' : 'Analyze capture'}</button>
        </div>
        {!captures.length && <p className="text-xs text-white/45">No successfully completed Feature 1 capture is available. Cancelled, failed, and in-progress captures cannot be selected.</p>}
        {currentCapture && <p className="text-xs text-white/45">Retained packet metadata: {formatNumber(currentCapture.packet_metadata_count, 0)} of {formatNumber(currentCapture.packet_count, 0)} packets{currentCapture.packet_metadata_truncated ? ' · truncated' : ''}. Analysis reads this retained metadata and does not reparse the PCAP.</p>}
        {analysisResult && <div role="status" className="rounded border border-white/10 bg-black/20 p-3 text-xs text-white/65">
          <div className="flex flex-wrap items-center gap-3"><span>Status: <strong className="text-cyan">{analysisResult.status}</strong></span><span>Packets: {formatNumber(analysisResult.packets_processed, 0)}</span><span>Alerts: {formatNumber(analysisResult.alert_count_total, 0)}</span><span>Source: {analysisResult.source_type}</span></div>
          {analysisResult.note && <p className="mt-2 text-amber-200">{analysisResult.note}</p>}
        </div>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex items-center gap-2"><Clock3 size={17} className="text-cyan" /><h2 className="font-display text-xl text-white">Detection configuration</h2></div>
        <Metric label="Configuration access" value={configurationAccess === 'admin' ? 'ADMIN EDIT' : configurationAccess === 'analyst' ? 'VIEW ONLY' : configurationAccess === 'forbidden' ? 'DENIED (403)' : configurationAccess === 'unauthenticated' ? 'SIGN IN REQUIRED' : configurationAccess === 'not_found' ? 'ENDPOINT NOT FOUND' : configurationAccess.toUpperCase()} detail={`Authenticated role: ${user?.role || 'unavailable'}`} />
        {!isAdmin && <p className="text-xs text-amber-200">Read-only access. Contact your SentinelAI administrator to modify detector settings.</p>}
        {configurationAccess === 'forbidden' && <p role="alert" className="text-xs text-amber-200">This operation requires administrator permissions. Detector status and saved settings remain read-only.</p>}
        {configurationAccess === 'unauthenticated' && <p role="alert" className="text-xs text-warning">Session expired. Please sign in again.</p>}
        {configurationAccess === 'not_found' && <p role="alert" className="text-xs text-warning">HTTP 404: the DDoS configuration endpoint is missing from the backend deployment. This is not an authorization denial.</p>}
        {configurationAccess === 'unavailable' && <p role="alert" className="text-xs text-warning">Cannot retrieve detector status. Check backend connectivity.</p>}
        <p className="text-xs text-white/45">Saved: {configurationEnvelope?.configuration_saved == null ? 'Unavailable' : configurationEnvelope.configuration_saved ? 'Yes' : 'No'} · version {configurationEnvelope?.configuration_version ?? 'Unavailable'} · updated {configurationEnvelope?.configuration_updated_at || 'Unavailable'}</p>
        {configurationState === 'NOT_CONFIGURED' && <p className="text-xs text-amber-200">Not configured. An administrator must save this detector's settings.</p>}
        {configurationEnvelope?.errors?.length > 0 && <ul className="list-disc pl-5 text-xs text-rose-200">{configurationEnvelope.errors.map((item) => <li key={item}>{item}</li>)}</ul>}
        {!isAdmin && configurationEnvelope?.configuration && <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/55">{JSON.stringify(configurationEnvelope.configuration, null, 2)}</pre>}
        {isAdmin && configurationAccess === 'admin' && <form noValidate onSubmit={saveConfiguration} className="space-y-3">
          <DetectorThresholdGuide feature="ddos" />
          {['INVALID', 'INVALID_CONFIGURATION'].includes(configurationState) && <p role="alert" className="text-xs text-rose-200">Configuration validation failed. Review the highlighted fields.</p>}
          <p className="text-xs text-white/50">Use the API field names: <code>observation_windows_seconds</code> (array), <code>alert_cooldown_seconds</code>, and <code>deduplication_scope</code>. Detector sections such as <code>volumetric</code> are top-level. Earlier editor names for observation window, cooldown, and nested detectors are normalized on save. All enabled detector thresholds and severity levels must be supplied. Supported windows: 1, 5, 10, and 60 seconds. No operational threshold defaults are supplied.</p>
          <label htmlFor="metrics-publish-interval-packets" className="block max-w-sm text-xs text-white/65">Metrics Publishing Interval (Packets)
            <div className="mt-1 flex items-center gap-2">
              <input
                id="metrics-publish-interval-packets"
                aria-label="Metrics Publishing Interval (Packets)"
                aria-required="true"
                aria-invalid={configurationValidationErrors.some((issue) => issue.path === 'metrics_publish_interval_packets')}
                type="number"
                inputMode="numeric"
                step="any"
                min="1"
                max="1000000"
                value={metricsIntervalPackets}
                onChange={(event) => {
                  setMetricsIntervalPackets(event.target.value);
                  setConfigurationValidationErrors((items) => items.filter((issue) => issue.path !== 'metrics_publish_interval_packets'));
                }}
                className="w-44 rounded border border-white/15 bg-[#050b14] px-3 py-2 font-mono text-sm text-cyan outline-none focus:border-cyan/50"
              />
              <span className="text-xs text-white/45">packets</span>
            </div>
            <span className="mt-1 block text-[10px] text-white/40">Required whole number from 1 to 1,000,000. No interval is prefilled for an unconfigured engine.</span>
          </label>
          <textarea aria-label="DDoS detection JSON configuration" value={configurationText} onChange={(event) => { setConfigurationText(event.target.value); setConfigurationValidationErrors([]); }} spellCheck="false" rows={15} className="w-full rounded border border-white/15 bg-[#050b14] p-3 font-mono text-xs text-cyan outline-none focus:border-cyan/50" placeholder="Enter the DDoS configuration JSON. Each enabled detector must include its required thresholds and severity." />
          {configurationValidationErrors.length > 0 && <div role="alert" className="space-y-1 rounded border border-rose-400/25 bg-rose-400/5 p-3 text-xs text-rose-200"><p className="font-semibold">Configuration validation errors</p>{configurationValidationErrors.map((issue, index) => <p key={`${issue.path}-${index}`}><code className="text-white">{issue.path}</code>: {issue.message}</p>)}</div>}
          <div className="flex flex-wrap items-center gap-2"><button type="submit" disabled={saving || !configurationText.trim()} className="rounded bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-40">{saving ? 'Saving…' : 'Validate and save thresholds'}</button><span className="text-[10px] text-white/35">The backend validates each enabled detector before saving a new configuration version.</span></div>
        </form>}
      </section>

      <section className="glass-card space-y-3 border border-white/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex items-center gap-2"><AlertTriangle size={17} className="text-warning" /><h2 className="font-display text-xl text-white">Observed DDoS detection history</h2></div><span className="text-[10px] uppercase tracking-wider text-white/40">DEMO / SIMULATED events excluded</span></div>
        {history.length ? <div className="space-y-3">{history.map((alert) => <article key={alert.alert_id} className="rounded-lg border border-cyan/15 bg-black/20 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2"><div><p className="font-semibold text-cyan">{alert.detection_category} · {alert.severity}</p><p className="mt-1 break-all font-mono text-[10px] text-white/40">{alert.alert_id} · flow {alert.flow_id}</p></div><span className="rounded border border-cyan/20 px-2 py-1 text-[10px] text-cyan">{alert.source_type} · {formatNumber(alert.confidence_score * 100, 1)}% evidence strength</span></div>
          <div className="mt-2 grid gap-1 text-xs text-white/55 sm:grid-cols-3"><span>Observed {formatTime(alert.first_observation || alert.timestamp)} to {formatTime(alert.last_observation || alert.timestamp)}</span><span>Capture {alert.capture_id || 'Unavailable'}</span><span>Destination {alert.destination_ip} | {formatNumber(alert.contributing_packet_count, 0)} packets</span></div>
          <p className="mt-2 text-xs text-white/60">{alert.explanation}</p>{alert.severity_interpretation && <p className="mt-1 text-[10px] text-white/40">{alert.severity_interpretation}</p>}<Evidence alert={alert} />
        </article>)}</div> : <div className="rounded border border-dashed border-white/15 p-6 text-center text-sm text-white/50">No observed DDoS alerts have been retained.</div>}
      </section>
      <p className="px-1 text-[10px] text-white/35">The engine observes metadata only. Source entropy and traffic concentration describe observed distributions; neither alone proves malicious activity. Software-level passive processing does not prove physical one-way isolation.</p>
    </main>
  </AppShell>;
}
