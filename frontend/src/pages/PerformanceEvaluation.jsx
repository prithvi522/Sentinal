import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, Download, Gauge, Play, RefreshCw, Square, XCircle } from 'lucide-react';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';

const fieldNames = ['maximum_records_per_run', 'maximum_duration_seconds', 'progress_update_interval_records', 'resource_sample_interval_ms'];
const blankConfig = Object.fromEntries(fieldNames.map((key) => [key, '']));
const blankWorkload = {
  workload_id: '', random_seed: '', flow_count: '', packets_per_flow: '',
  protocol_weights: '{"TCP":80,"UDP":20}', application_weights: '{"GENERIC":1}',
  packet_size_min_bytes: '', packet_size_max_bytes: '', warmup_records: '0',
  capture_format: 'PCAP', source_count: '1', destination_count: '1',
  direction_mode: 'EXTERNAL', packet_interval_microseconds: '20000',
};
const initialRequest = { source_classification: 'SYNTHETIC_BENCHMARK', feature_code: 'FEATURE2', capture_id: '', record_limit: '', duration_seconds: '', stages: ['FEATURE2_EXTRACTION'], synthetic_workload: blankWorkload };
const pipelineStages = [
  'PCAP_PARSER', 'FEATURE1_INGESTION', 'FEATURE2_EXTRACTION',
  'FEATURE3_DETECTION', 'FEATURE4_DETECTION', 'FEATURE5_DETECTION',
  'FEATURE6_DETECTION', 'FEATURE7_DETECTION', 'FEATURE8_DETECTION',
  'ALERT_PERSISTENCE', 'FEATURE11_INCIDENT_CORRELATION', 'END_TO_END_REPLAY',
];
const fmt = (value, digits = 2) => value === null || value === undefined ? 'Unavailable' : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
const time = (value) => value ? new Date(value).toLocaleString() : '—';
const measureValue = (measure) => measure?.value === null || measure?.value === undefined ? 'Unavailable' : `${fmt(measure.value)} ${measure.unit || ''}`;

const processingPps = (run) => run.results?.packet_processing?.processing_packets_per_second?.value
  ?? run.results?.end_to_end?.processing_packets_per_second
  ?? run.results?.stages?.replay?.throughput_records_per_second ?? null;
const processingMbps = (run) => run.results?.packet_processing?.processing_megabits_per_second?.value
  ?? run.results?.end_to_end?.processing_megabits_per_second
  ?? run.results?.stages?.replay?.processing_megabits_per_second ?? null;

function Metric({ label, value, detail }) {
  return <div className="rounded-xl border border-white/10 bg-black/20 p-4">
    <p className="text-[10px] uppercase tracking-[0.18em] text-white/45">{label}</p>
    <p className="mt-2 break-words text-lg font-semibold text-cyan">{value}</p>
    {detail && <p className="mt-1 text-xs text-white/40">{detail}</p>}
  </div>;
}

function getDetail(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => `${item.loc?.slice(-1)[0] || 'field'}: ${item.msg}`).join(' · ');
  return typeof detail === 'string' ? detail : error?.message || 'Request failed';
}

export default function PerformanceEvaluation() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [configuration, setConfiguration] = useState(blankConfig);
  const [configState, setConfigState] = useState('UNCONFIGURED');
  const [configUpdatedAt, setConfigUpdatedAt] = useState(null);
  const [captures, setCaptures] = useState([]);
  const [history, setHistory] = useState([]);
  const [totalRuns, setTotalRuns] = useState(0);
  const [request, setRequest] = useState(initialRequest);
  const [pcapFile, setPcapFile] = useState(null);
  const [baselineId, setBaselineId] = useState('');
  const [candidateId, setCandidateId] = useState('');
  const [chartSource, setChartSource] = useState('');
  const [comparison, setComparison] = useState(null);
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async (loadConfiguration = false) => {
    const [statusResult, historyResult, captureResult] = await Promise.allSettled([
      api.get('/unidirectional/performance/status'),
      api.get('/unidirectional/performance/benchmarks?limit=50&offset=0'),
      api.get('/unidirectional/performance/captures?limit=50&offset=0'),
    ]);
    if (statusResult.status === 'fulfilled') setStatus(statusResult.value.data);
    else setNotice(getDetail(statusResult.reason));
    if (historyResult.status === 'fulfilled') {
      setHistory(historyResult.value.data.items || []);
      setTotalRuns(historyResult.value.data.total || 0);
    }
    if (captureResult.status === 'fulfilled') setCaptures(captureResult.value.data.items || []);
    if (loadConfiguration) {
      try {
        const { data } = await api.get('/unidirectional/performance/configuration');
        setConfigState(data.configuration_state || data.state);
        setConfigUpdatedAt(data.configuration_updated_at || null);
        setConfiguration(data.configuration ? Object.fromEntries(fieldNames.map((key) => [key, String(data.configuration[key])])) : blankConfig);
      } catch (error) {
        setConfigState(error?.response?.status === 401 ? 'SESSION_EXPIRED' : 'UNAVAILABLE');
        if (!notice) setNotice(getDetail(error));
      }
    }
    setLoading(false);
  }, [notice]);

  useEffect(() => {
    loadData(true);
    const timer = window.setInterval(() => loadData(false), 3000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  const completed = useMemo(() => history.filter((run) => run.state === 'COMPLETED'), [history]);
  const availableChartSources = useMemo(() => [...new Set(completed
    .filter((run) => processingPps(run) !== null || processingMbps(run) !== null)
    .map((run) => run.source_classification))], [completed]);
  const selectedChartSource = chartSource || availableChartSources[0] || '';
  const chartRows = useMemo(() => completed.filter((run) => run.source_classification === selectedChartSource).slice().reverse().map((run) => ({
    run: run.run_id.slice(0, 8), source: run.source_classification,
    pps: processingPps(run),
    mbps: processingMbps(run),
  })).filter((row) => row.pps !== null || row.mbps !== null), [completed, selectedChartSource]);
  const activeRun = status?.active_run;
  const latestResults = completed[0]?.results;
  const allowedFeatures = ['SYNTHETIC_FIXTURE', 'SYNTHETIC_BENCHMARK'].includes(request.source_classification)
    ? ['FEATURE2'] : request.source_classification === 'LIVE_CAPTURE'
      ? ['FEATURE1'] : ['SYNTHETIC_PIPELINE_BENCHMARK', 'REAL_PCAP_PIPELINE'].includes(request.source_classification)
        ? ['END_TO_END'] : Array.from({ length: 11 }, (_, index) => 'FEATURE' + (index + 1));

  async function saveConfiguration(event) {
    event.preventDefault();
    setNotice('');
    const payload = {};
    for (const key of fieldNames) {
      if (!/^\d+$/.test(configuration[key] || '')) {
        setNotice(`${key} is required and must be a positive integer.`);
        return;
      }
      const value = Number(configuration[key]);
      if (!Number.isSafeInteger(value) || value <= 0) {
        setNotice(`${key} must be a positive safe integer.`);
        return;
      }
      payload[key] = value;
    }
    setBusy(true);
    try {
      const { data } = await api.put('/unidirectional/performance/configuration', payload);
      setConfigState(data.state);
      setConfiguration(Object.fromEntries(fieldNames.map((key) => [key, String(data.configuration[key])])));
      setNotice(`Benchmark limits saved (configuration version ${data.version}).`);
      await loadData();
    } catch (error) { setNotice(getDetail(error)); }
    finally { setBusy(false); }
  }

  function changeSource(source) {
    const next = { ...request, source_classification: source, capture_id: '' };
    if (source === 'SYNTHETIC_FIXTURE' || source === 'SYNTHETIC_BENCHMARK') { next.feature_code = 'FEATURE2'; next.stages = ['FEATURE2_EXTRACTION']; }
    else if (source === 'SYNTHETIC_PIPELINE_BENCHMARK' || source === 'REAL_PCAP_PIPELINE') { next.feature_code = 'END_TO_END'; next.stages = ['PCAP_PARSER', 'FEATURE1_INGESTION', 'FEATURE2_EXTRACTION', 'END_TO_END_REPLAY']; }
    else if (source === 'LIVE_CAPTURE') { next.feature_code = 'FEATURE1'; next.stages = ['LIVE_CAPTURE_SNAPSHOT']; }
    else { next.feature_code = 'FEATURE1'; next.stages = ['METADATA_SCAN']; }
    setRequest(next);
  }

  function changeFeature(feature) {
    if (['SYNTHETIC_PIPELINE_BENCHMARK', 'REAL_PCAP_PIPELINE'].includes(request.source_classification)) {
      setRequest({ ...request, feature_code: 'END_TO_END' });
      return;
    }
    let stages = ['EXISTING_RUNTIME_METRICS'];
    if (feature === 'FEATURE1') stages = ['METADATA_SCAN'];
    if (feature === 'FEATURE2') stages = ['SYNTHETIC_FIXTURE', 'SYNTHETIC_BENCHMARK'].includes(request.source_classification) ? ['FEATURE2_EXTRACTION'] : ['METADATA_SCAN', 'FEATURE2_EXTRACTION'];
    if (request.source_classification === 'LIVE_CAPTURE') stages = ['LIVE_CAPTURE_SNAPSHOT'];
    setRequest({ ...request, feature_code: feature, stages });
  }

  async function startBenchmark(event) {
    event.preventDefault();
    setNotice('');
    if (!isAdmin) { setNotice('Administrator permission is required to start benchmark runs.'); return; }
    const synthetic = ['SYNTHETIC_BENCHMARK', 'SYNTHETIC_PIPELINE_BENCHMARK'].includes(request.source_classification);
    const uploadedPcap = request.source_classification === 'REAL_PCAP_PIPELINE';
    let syntheticWorkload;
    if (synthetic) {
      const integerFields = [
        'random_seed', 'flow_count', 'packets_per_flow', 'packet_size_min_bytes',
        'packet_size_max_bytes', 'warmup_records', 'source_count',
        'destination_count', 'packet_interval_microseconds',
      ];
      const values = {};
      for (const field of integerFields) {
        const raw = request.synthetic_workload?.[field] ?? (field === 'warmup_records' ? '0' : '');
        if (!/^\d+$/.test(String(raw))) { setNotice(`${field} is required and must be a nonnegative integer.`); return; }
        values[field] = Number(raw);
        if (field !== 'random_seed' && field !== 'warmup_records' && values[field] < 1) {
          setNotice(field + ' must be at least 1.');
          return;
        }
        if (!Number.isSafeInteger(values[field])) { setNotice(`${field} must be a safe integer.`); return; }
      }
      let protocolWeights;
      try { protocolWeights = JSON.parse(request.synthetic_workload.protocol_weights); }
      catch { setNotice('Protocol distribution must be valid JSON such as {"TCP":80,"UDP":20}.'); return; }
      if (!protocolWeights || typeof protocolWeights !== 'object' || Array.isArray(protocolWeights)) { setNotice('Protocol distribution must be a JSON object.'); return; }
      let applicationWeights;
      try { applicationWeights = JSON.parse(request.synthetic_workload.application_weights); }
      catch { setNotice('Application distribution must be valid JSON such as {"DNS":1,"TLS":1}.'); return; }
      if (!applicationWeights || typeof applicationWeights !== 'object' || Array.isArray(applicationWeights)) { setNotice('Application distribution must be a JSON object.'); return; }
      syntheticWorkload = {
        workload_id: request.synthetic_workload.workload_id.trim(), ...values,
        protocol_weights: protocolWeights, application_weights: applicationWeights,
        capture_format: request.synthetic_workload.capture_format,
        direction_mode: request.synthetic_workload.direction_mode,
      };
      if (!syntheticWorkload.workload_id) { setNotice('A workload ID is required for reproducible benchmark history.'); return; }
      if (syntheticWorkload.flow_count * syntheticWorkload.packets_per_flow > 20000) { setNotice('Synthetic input is bounded to 20,000 packet records per run.'); return; }
    }
    if (uploadedPcap && !pcapFile) { setNotice('Choose a .pcap or .pcapng file for this offline pipeline run.'); return; }
    const recordLimit = synthetic ? syntheticWorkload.flow_count * syntheticWorkload.packets_per_flow : Number(request.record_limit);
    const duration = Number(request.duration_seconds);
    if (!Number.isSafeInteger(recordLimit) || recordLimit <= 0 || !Number.isSafeInteger(duration) || duration <= 0) {
      setNotice('Workload record count and duration are required positive integers.'); return;
    }
    if (!request.stages.length) { setNotice('Select at least one processing stage.'); return; }
    const payload = { ...request, record_limit: recordLimit, duration_seconds: duration,
      ...(synthetic ? { synthetic_workload: syntheticWorkload } : {}) };
    if (!synthetic) delete payload.synthetic_workload;
    if (payload.source_classification === 'REAL_PCAP' || payload.source_classification === 'REAL_PCAPNG') {
      if (!payload.capture_id) { setNotice('Select a completed capture before starting.'); return; }
    } else delete payload.capture_id;
    setBusy(true);
    try {
      let data;
      if (uploadedPcap) {
        const form = new FormData();
        form.append('file', pcapFile);
        form.append('request_json', JSON.stringify(payload));
        ({ data } = await api.post('/unidirectional/performance/benchmarks/pcap', form));
      } else {
        ({ data } = await api.post('/unidirectional/performance/benchmarks', payload));
      }
      setNotice(`Benchmark ${data.run_id} was queued as ${data.source_classification}.`);
      await loadData();
    } catch (error) { setNotice(getDetail(error)); }
    finally { setBusy(false); }
  }

  async function cancelBenchmark(runId) {
    setBusy(true);
    try { await api.post(`/unidirectional/performance/benchmarks/${runId}/cancel`); setNotice('Cancellation requested.'); await loadData(); }
    catch (error) { setNotice(getDetail(error)); }
    finally { setBusy(false); }
  }

  async function compareRuns() {
    setBusy(true);
    try {
      const { data } = await api.post('/unidirectional/performance/benchmarks/compare', { baseline_run_id: baselineId, candidate_run_id: candidateId });
      setComparison(data);
      if (!data.compatible) setNotice(`Runs are not comparable: ${(data.incompatibilities || []).join(', ')}`);
    } catch (error) { setNotice(getDetail(error)); }
    finally { setBusy(false); }
  }

  async function downloadReport(runId, format) {
    try {
      const { data } = await api.get(`/unidirectional/performance/benchmarks/${runId}/export/${format}`, { responseType: 'blob' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(data);
      link.download = `sentinelai-performance-${runId}.${format}`;
      link.click();
      URL.revokeObjectURL(link.href);
    } catch (error) { setNotice(getDetail(error)); }
  }

  const showCapturePicker = request.source_classification === 'REAL_PCAP' || request.source_classification === 'REAL_PCAPNG';
  const selectableCaptures = captures.filter((capture) => capture.provenance_verified && capture.source_classification === request.source_classification);
  const isRunning = activeRun && ['QUEUED', 'RUNNING'].includes(activeRun.state);

  return <AppShell>
    <div className="h-full overflow-y-auto p-4 pb-24 text-white md:p-6">
      <div className="mx-auto max-w-7xl space-y-5">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div><p className="text-xs uppercase tracking-[0.25em] text-cyan/70">Feature 12</p>
            <h1 className="mt-1 font-display text-3xl">Performance Evaluation</h1>
            <p className="mt-2 max-w-3xl text-sm text-white/50">Explicit, bounded measurements of retained metadata, Feature 2 extraction, and isolated multi-stage offline PCAP processing. Live sensor sampling only reads an already active authorized session.</p>
          </div>
          <button onClick={loadData} className="inline-flex items-center gap-2 rounded-lg border border-cyan/30 px-3 py-2 text-sm text-cyan"><RefreshCw size={15} /> Refresh</button>
        </header>

        {notice && <div className="flex items-start gap-2 rounded-lg border border-amber-400/25 bg-amber-400/10 p-3 text-sm text-amber-100"><XCircle size={16} className="mt-0.5 shrink-0" />{notice}</div>}

        <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Measurement status" value={loading ? 'Loading' : status?.history?.state || 'Unavailable'} detail={`${totalRuns} persisted run${totalRuns === 1 ? '' : 's'}`} />
          <Metric label="Active benchmark" value={isRunning ? activeRun.state : 'None'} detail={isRunning ? activeRun.run_id : 'Workers are never started automatically'} />
          <Metric label="Passive sensor" value={status?.sources?.live_capture?.status || 'Unavailable'} detail={status?.sources?.live_capture?.available_for_sampling ? 'Can be sampled; Feature 12 will not start it' : 'No active sensor sample available'} />
          <Metric label="Completed captures" value={fmt(status?.sources?.completed_capture_count, 0)} detail="Select only provenance-verified PCAP metadata" />
        </section>

        {status?.history?.state === 'NO_PERFORMANCE_DATA' && <div className="rounded-xl border border-cyan/20 bg-cyan/5 p-4 text-sm text-cyan-50">NO_PERFORMANCE_DATA — no benchmark runs are stored yet. Save explicit administrator limits and start a run to create measurements.</div>}

        <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
          <h2 className="flex items-center gap-2 text-lg font-semibold"><Gauge size={18} className="text-cyan" /> Administrator benchmark limits</h2>
          <p className="mt-1 text-xs text-white/45">State: {configState} · saved version {status?.configuration?.version ?? 'Unavailable'} · updated {configUpdatedAt || 'Unavailable'}.</p>
          {isAdmin ? <>
          <p className="mt-1 text-xs text-white/45">All values are required; no operating limits are prefilled when configuration is missing.</p>
          <form onSubmit={saveConfiguration} className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {fieldNames.map((key) => <label key={key} className="text-xs text-white/60">{key.replaceAll('_', ' ')}
              <input type="number" min="1" step="1" required value={configuration[key] || ''} onChange={(event) => setConfiguration({ ...configuration, [key]: event.target.value })}
                className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white" />
            </label>)}
            <div className="flex items-end"><button disabled={busy} className="rounded-lg bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-50">Save limits</button></div>
          </form>
          {status?.configuration?.errors?.map((error) => <p key={error} className="mt-2 text-xs text-amber-200">{error}</p>)}
          </> : configuration !== blankConfig && <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/55">{JSON.stringify(Object.fromEntries(fieldNames.map((key) => [key, configuration[key]])), null, 2)}</pre>}
          {!isAdmin && status?.configuration?.errors?.map((error) => <p key={error} className="mt-2 text-xs text-amber-200">{error}</p>)}
        </section>

        <section className="grid gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(350px,.9fr)]">
          <form onSubmit={startBenchmark} className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
            <h2 className="flex items-center gap-2 text-lg font-semibold"><Play size={17} className="text-cyan" /> Explicit benchmark run</h2>
            {!isAdmin && <p className="mt-2 text-xs text-amber-200">Read-only access. Administrator role is required to configure, start, or cancel runs.</p>}
            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-white/60">Source classification<select disabled={request.source_classification === 'LIVE_CAPTURE' && !status?.sources?.live_capture?.available_for_sampling} value={request.source_classification} onChange={(event) => changeSource(event.target.value)} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white">
                <option value="SYNTHETIC_BENCHMARK">SYNTHETIC_BENCHMARK · reproducible isolated workload</option>
                <option value="SYNTHETIC_PIPELINE_BENCHMARK">SYNTHETIC_PIPELINE_BENCHMARK · isolated parser-to-detection pipeline</option>
                <option value="REAL_PCAP_PIPELINE">REAL_PCAP_PIPELINE · uploaded offline capture through isolated pipeline</option>
                <option value="SYNTHETIC_FIXTURE">SYNTHETIC_FIXTURE · legacy test fixture</option>
                <option value="LIVE_CAPTURE">LIVE_CAPTURE · sample active sensor</option>
                <option value="REAL_PCAP">REAL_PCAP · completed capture metadata</option>
                <option value="REAL_PCAPNG">REAL_PCAPNG · completed capture metadata</option>
              </select></label>
              <label className="text-xs text-white/60">Feature<select value={request.feature_code} onChange={(event) => changeFeature(event.target.value)} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white">
                {allowedFeatures.map((feature) => <option key={feature} value={feature}>{feature}</option>)}
              </select></label>
              {showCapturePicker && <label className="text-xs text-white/60 sm:col-span-2">Verified completed capture<select required value={request.capture_id} onChange={(event) => setRequest({ ...request, capture_id: event.target.value })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white">
                <option value="">Select capture</option>{selectableCaptures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {fmt(capture.metadata_record_count, 0)} retained records</option>)}
              </select>{selectableCaptures.length === 0 && <span className="mt-1 block text-amber-200/70">No provenance-verified completed capture is available for this type.</span>}</label>}
              {request.source_classification === 'REAL_PCAP_PIPELINE' && <label className="text-xs text-white/60 sm:col-span-2">Offline PCAP/PCAPNG file<input type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap,application/octet-stream" required onChange={(event) => setPcapFile(event.target.files?.[0] || null)} className="mt-1 block w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white file:mr-3 file:rounded file:border-0 file:bg-cyan file:px-3 file:py-1 file:text-black" /><span className="mt-1 block text-[10px] text-white/35">The file is parsed offline; detector outputs and capture metadata use a temporary per-run SQLite database. Upload is bounded by server configuration.</span>{pcapFile && <span className="mt-1 block text-cyan/70">Selected: {pcapFile.name} · {fmt(pcapFile.size, 0)} bytes</span>}</label>}
              {['SYNTHETIC_BENCHMARK', 'SYNTHETIC_PIPELINE_BENCHMARK'].includes(request.source_classification) && <div className="sm:col-span-2 rounded-lg border border-amber-300/20 bg-amber-300/5 p-3">
                <p className="text-xs font-semibold text-amber-100">{request.source_classification === 'SYNTHETIC_PIPELINE_BENCHMARK' ? 'Seeded PCAP/PCAPNG pipeline workload · no packets are transmitted' : 'Deterministic Feature 2 workload · no packets are transmitted'}</p>
                <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  {['workload_id', 'random_seed', 'flow_count', 'packets_per_flow', 'packet_size_min_bytes', 'packet_size_max_bytes', 'warmup_records', ...(request.source_classification === 'SYNTHETIC_PIPELINE_BENCHMARK' ? ['source_count', 'destination_count', 'packet_interval_microseconds'] : [])].map((key) => <label key={key} className="text-[11px] text-white/55">{key.replaceAll('_', ' ')}
                    <input type={key === 'workload_id' ? 'text' : 'number'} min={key === 'warmup_records' || key === 'random_seed' ? '0' : '1'} step="1" required={key !== 'warmup_records'} value={request.synthetic_workload[key]} onChange={(event) => setRequest({ ...request, synthetic_workload: { ...request.synthetic_workload, [key]: event.target.value } })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-2 py-2 text-xs text-white" />
                  </label>)}
                  <label className="text-[11px] text-white/55 sm:col-span-2">Protocol weights (JSON)
                    <input type="text" required value={request.synthetic_workload.protocol_weights} onChange={(event) => setRequest({ ...request, synthetic_workload: { ...request.synthetic_workload, protocol_weights: event.target.value } })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-2 py-2 text-xs text-white" />
                    <span className="mt-1 block text-[10px] text-white/35">Allowed keys: TCP, UDP, ICMP, OTHER. Values are relative weights. Maximum workload: 20,000 packets.</span>
                  </label>
                  {request.source_classification === 'SYNTHETIC_PIPELINE_BENCHMARK' && <>
                    <label className="text-[11px] text-white/55">Application weights (JSON)
                      <input type="text" required value={request.synthetic_workload.application_weights} onChange={(event) => setRequest({ ...request, synthetic_workload: { ...request.synthetic_workload, application_weights: event.target.value } })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-2 py-2 text-xs text-white" />
                      <span className="mt-1 block text-[10px] text-white/35">Allowed keys: GENERIC, DNS, TLS, QUIC. Weights are relative; packet contents remain metadata-only.</span>
                    </label>
                    <label className="text-[11px] text-white/55">Capture format
                      <select value={request.synthetic_workload.capture_format} onChange={(event) => setRequest({ ...request, synthetic_workload: { ...request.synthetic_workload, capture_format: event.target.value } })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-2 py-2 text-xs text-white">
                        <option value="PCAP">PCAP</option><option value="PCAPNG">PCAPNG</option>
                      </select>
                    </label>
                    <label className="text-[11px] text-white/55">Protected network direction
                      <select value={request.synthetic_workload.direction_mode} onChange={(event) => setRequest({ ...request, synthetic_workload: { ...request.synthetic_workload, direction_mode: event.target.value } })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-2 py-2 text-xs text-white">
                        <option value="EXTERNAL">External endpoints</option>
                        <option value="PROTECTED_TO_EXTERNAL">Protected to external</option>
                        <option value="EXTERNAL_TO_PROTECTED">External to protected</option>
                        <option value="INTERNAL">Protected internal</option>
                      </select>
                      <span className="mt-1 block text-[10px] text-white/35">Protected modes require a valid existing administrator CIDR configuration.</span>
                    </label>
                  </>}
                </div>
                <p className="mt-2 text-[11px] text-white/45">Requested packet records: {Number(request.synthetic_workload.flow_count || 0) * Number(request.synthetic_workload.packets_per_flow || 0)} · concurrency: 1 sequential worker.</p>
              </div>}
              {!['SYNTHETIC_BENCHMARK', 'SYNTHETIC_PIPELINE_BENCHMARK'].includes(request.source_classification) && <label className="text-xs text-white/60">Record limit<input required type="number" min="1" step="1" value={request.record_limit} onChange={(event) => setRequest({ ...request, record_limit: event.target.value })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white" /></label>}
              <label className="text-xs text-white/60">Duration (seconds)<input required type="number" min="1" step="1" value={request.duration_seconds} onChange={(event) => setRequest({ ...request, duration_seconds: event.target.value })} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white" /></label>
              {['SYNTHETIC_PIPELINE_BENCHMARK', 'REAL_PCAP_PIPELINE'].includes(request.source_classification) && <fieldset className="sm:col-span-2 rounded border border-white/10 bg-black/20 p-3">
                <legend className="px-1 text-xs text-white/60">Stages to measure</legend>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">{pipelineStages.map((stage) => <label key={stage} className="flex items-center gap-2 text-[11px] text-white/60">
                  <input type="checkbox" checked={request.stages.includes(stage)} onChange={(event) => setRequest({ ...request, stages: event.target.checked ? [...request.stages, stage] : request.stages.filter((item) => item !== stage) })} />
                  {stage.replaceAll('_', ' ')}
                </label>)}</div>
                <p className="mt-2 text-[10px] text-white/35">END TO END REPLAY exercises the existing replay path and records missing detector configurations as unavailable. It does not activate live sensors.</p>
              </fieldset>}
              <div className="sm:col-span-2 rounded border border-white/10 bg-black/20 p-3 text-xs text-white/45">Stages: {request.stages.join(', ')}. Synthetic fixtures never run detection engines and are not capacity claims. Offline runs are blocked while ingestion, replay, or the passive sensor is active.</div>
              <button disabled={busy || !isAdmin || configState !== 'CONFIGURED'} className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:opacity-40"><Play size={14} /> Start benchmark</button>
            </div>
          </form>

          <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
            <h2 className="flex items-center gap-2 text-lg font-semibold"><Activity size={18} className="text-cyan" /> Current execution</h2>
            {isRunning ? <>
              <div className="mt-3 flex items-center justify-between gap-2 text-sm"><span>{activeRun.source_classification} · {activeRun.feature_code}</span>{isAdmin && <button disabled={busy} onClick={() => cancelBenchmark(activeRun.run_id)} className="inline-flex items-center gap-1 rounded border border-rose-400/30 px-2 py-1 text-xs text-rose-200"><Square size={12} /> Cancel</button>}</div>
              <p className="mt-2 break-all text-xs text-white/40">{activeRun.run_id} · {activeRun.progress?.phase}</p>
              <div className="mt-3 h-2 overflow-hidden rounded bg-white/10"><div className="h-full bg-cyan transition-all" style={{ width: `${Math.min(100, activeRun.progress?.percent || 0)}%` }} /></div>
              <p className="mt-1 text-right text-xs text-white/45">{fmt(activeRun.progress?.records_processed, 0)} / {fmt(activeRun.progress?.records_total, 0)} records · {fmt(activeRun.progress?.percent, 1)}%</p>
            </> : <p className="mt-3 text-sm text-white/45">No active benchmark run.</p>}
          </div>
        </section>

        <section className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="text-lg font-semibold">Throughput by completed run</h2>{availableChartSources.length > 1 && <label className="text-xs text-white/50">Source<select value={selectedChartSource} onChange={(event) => setChartSource(event.target.value)} className="ml-2 rounded border border-white/15 bg-black/40 px-2 py-1 text-white">{availableChartSources.map((source) => <option key={source}>{source}</option>)}</select></label>}</div>
            {chartRows.length ? <div className="mt-3 h-64"><ResponsiveContainer width="100%" height="100%"><LineChart data={chartRows} margin={{ top: 5, right: 12, bottom: 5, left: 0 }}><CartesianGrid strokeDasharray="3 3" stroke="#ffffff18" /><XAxis dataKey="run" stroke="#94a3b8" /><YAxis yAxisId="pps" stroke="#22d3ee" /><YAxis yAxisId="mbps" orientation="right" stroke="#a78bfa" /><Tooltip contentStyle={{ background: '#0b1220', border: '1px solid #334155' }} /><Line yAxisId="pps" type="monotone" dataKey="pps" name="Processing packets/s" stroke="#22d3ee" connectNulls={false} /><Line yAxisId="mbps" type="monotone" dataKey="mbps" name="Processing Mbps" stroke="#a78bfa" connectNulls={false} /></LineChart></ResponsiveContainer></div> : <p className="mt-3 text-sm text-white/40">NO_PERFORMANCE_DATA — no completed runs have numeric throughput measurements.</p>}
            <p className="mt-2 text-[11px] text-white/35">Synthetic fixtures are visibly identified in history and must not be interpreted as deployment capacity.</p>
          </div>
          <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
            <h2 className="text-lg font-semibold">Latest actual measurements</h2>
            {latestResults ? <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric label="Processing throughput" value={measureValue(latestResults.packet_processing?.processing_packets_per_second || (latestResults.end_to_end?.processing_packets_per_second !== undefined ? { value: latestResults.end_to_end.processing_packets_per_second, unit: 'packets/s' } : null))} detail={latestResults.end_to_end ? 'Selected offline pipeline stages' : 'Benchmark worker processing time'} />
              <Metric label="Feature 2 flows/sec" value={measureValue(latestResults.flow_processing?.processing_flows_per_second)} detail={measureValue(latestResults.flow_processing?.flows_processed)} />
              <Metric label="Processing bandwidth" value={measureValue(latestResults.packet_processing?.processing_megabits_per_second || (latestResults.end_to_end?.processing_megabits_per_second !== undefined ? { value: latestResults.end_to_end.processing_megabits_per_second, unit: 'Mbps' } : null))} detail="Offline processing only; unavailable if processed bytes are not counted" />
              <Metric label="Capture-time rate" value={measureValue(latestResults.capture_time_rate?.packets_per_second)} detail={latestResults.capture_time_rate?.timestamp_source || 'Observed timestamps only'} />
              <Metric label="Feature extraction p50" value={measureValue(latestResults.latency?.feature2_extraction?.median)} detail={`${latestResults.latency?.feature2_extraction?.sample_count ?? 0} measured samples`} />
              <Metric label="Feature extraction p95" value={measureValue(latestResults.latency?.feature2_extraction?.p95)} detail="Requires at least 20 samples" />
              <Metric label="Feature extraction p99" value={measureValue(latestResults.latency?.feature2_extraction?.p99)} detail="Requires at least 20 samples" />
              <Metric label="Worker CPU" value={measureValue(latestResults.resources?.cpu_utilization)} detail={latestResults.resources?.cpu_scope || 'Measurement scope unavailable'} />
              <Metric label="Sampled peak process memory" value={measureValue(latestResults.resources?.process_memory_peak_sampled)} detail={latestResults.resources?.peak_memory_semantics || 'Sampling semantics unavailable'} />
              <Metric label="Sampled average process memory" value={measureValue(latestResults.resources?.process_memory_average_sampled)} detail="Arithmetic mean of available OS working-set samples" />
              <Metric label="Queue depth" value={measureValue(latestResults.queue?.current_depth)} detail={`Observed packet drops: ${measureValue(latestResults.dropped_packets)}`} />
              <Metric label="Flow drops" value={measureValue(latestResults.flow_drops)} detail="Feature 2 state-cap drop evidence" />
              <Metric label="Processing errors" value={measureValue(latestResults.processing_errors)} detail="Measured failed records" />
              <Metric label="Capture lookup" value={measureValue(latestResults.database?.capture_lookup_duration)} detail="Measured database query duration" />
              <Metric label="Feature snapshot query" value={measureValue(latestResults.database?.feature_metric_snapshot_duration)} detail="Measured database query duration" />
              <Metric label="Final result commit" value={measureValue(latestResults.database?.final_result_commit_duration)} detail="Initial full summary commit; timing value is saved in a follow-up update" />
            </div> : <p className="mt-3 text-sm text-white/40">No persisted benchmark result is available.</p>}
            {latestResults?.proposal_targets && <div className="mt-4 grid gap-3 md:grid-cols-3">
              <Metric label="Proposal target · 15,000 flows/s" value={latestResults.proposal_targets.flows_per_second_15000?.status || 'NOT_MEASURED'} detail={`Measured: ${fmt(latestResults.proposal_targets.flows_per_second_15000?.measured)} flows/s · target only`} />
              <Metric label="Proposal target · 100 Mbps processing" value={latestResults.proposal_targets.processing_100_mbps?.status || 'NOT_MEASURED'} detail={`Measured: ${fmt(latestResults.proposal_targets.processing_100_mbps?.measured)} Mbps · offline processing only`} />
              <Metric label="Physical NIC line rate" value={latestResults.proposal_targets.live_nic_line_rate?.status || 'NOT_MEASURED'} detail={latestResults.proposal_targets.live_nic_line_rate?.reason || 'No physical line-rate measurement'} />
            </div>}
            {latestResults?.stage_coverage && <p className="mt-3 text-[11px] text-white/40">Measured stages: {(latestResults.stage_coverage.measured_stages || []).join(', ') || 'None'} · Requested stages: {(latestResults.stage_coverage.requested_stages || []).join(', ') || 'None'}.</p>}
          </div>
        </section>

        {latestResults?.stages && <section className="rounded-xl border border-cyan/20 bg-slate-950/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-semibold">Measured pipeline stages</h2>
            <span className="text-[11px] text-white/40">Benchmark {completed[0]?.run_id}</span>
          </div>
          <p className="mt-1 text-xs text-white/45">Source: {completed[0]?.source_classification} · full pipeline claim: {latestResults.stage_coverage?.full_pipeline_claim_allowed ? 'ALLOWED' : 'BLOCKED / PARTIAL'}.</p>
          {(latestResults.stage_coverage?.full_pipeline_blockers || []).map((reason) => <p key={reason} className="mt-1 text-xs text-amber-200">{reason}</p>)}
          <div className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {Object.entries(latestResults.stages).filter(([key, stage]) => key !== 'detection_engines' && stage && typeof stage === 'object' && (stage.name || stage.state)).map(([key, stage]) => <div key={key} className="rounded-lg border border-white/10 bg-black/20 p-3">
              <div className="flex items-start justify-between gap-2"><h3 className="text-sm font-semibold">{stage.name || key.replaceAll('_', ' ')}</h3><span className="text-[10px] text-cyan">{stage.state || 'UNAVAILABLE'}</span></div>
              {stage.reason && <p className="mt-1 text-[11px] text-amber-200/80">{stage.reason}</p>}
              <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-white/50">
                <span>Duration: {fmt(stage.duration_seconds, 4)} s</span>
                <span>Rate: {fmt(stage.throughput_records_per_second)} records/s</span>
                <span>Input: {fmt(stage.input_records, 0)}</span>
                <span>Processed: {fmt(stage.processed_records, 0)}</span>
                <span>Output: {fmt(stage.output_records, 0)}</span>
                <span>Latency p50/p95/p99: {fmt(stage.latency?.p50_ms, 4)} / {fmt(stage.latency?.p95_ms, 4)} / {fmt(stage.latency?.p99_ms, 4)} ms</span>
                <span>Errors: {fmt(stage.errors, 0)}</span>
                <span>Drops: {fmt(stage.dropped_records, 0)}</span>
                <span>CPU thread: {fmt(stage.resources?.cpu_thread_seconds, 4)} s</span>
                <span>Sampled peak memory: {fmt(stage.resources?.memory?.peak_sampled_working_set_bytes, 0)} B</span>
              </div>
            </div>)}
          </div>
          {latestResults.stages.detection_engines && <div className="mt-4 overflow-x-auto">
            <h3 className="mb-2 text-sm font-semibold">Feature 3–8 engine results</h3>
            <table className="w-full min-w-[760px] text-left text-xs"><thead className="text-white/40"><tr>
              <th className="p-2">Engine</th><th className="p-2">State</th><th className="p-2">Config version / digest</th><th className="p-2">Received / processed</th><th className="p-2">Alerts persisted</th><th className="p-2">Processing latency</th><th className="p-2">Errors / drops</th>
            </tr></thead><tbody>{Object.entries(latestResults.stages.detection_engines).map(([feature, engine]) => <tr key={feature} className="border-t border-white/5 align-top">
              <td className="p-2 font-semibold">{feature}</td><td className="p-2">{engine.state}</td>
              <td className="max-w-[220px] break-all p-2 text-white/45">{engine.configuration_version ?? 'Unavailable'} · {engine.configuration_sha256 || 'No saved configuration'}</td>
              <td className="p-2">{fmt(engine.records_received, 0)} / {fmt(engine.records_processed, 0)}</td>
              <td className="p-2">{fmt(engine.alerts_persisted, 0)}</td>
              <td className="p-2">{fmt(engine.processing_latency?.mean_ms, 4)} ms average · p50/p95/p99 unavailable</td>
              <td className="p-2">{fmt(engine.errors, 0)} / {fmt(engine.dropped_records, 0)}{engine.reason && <p className="mt-1 text-amber-200/70">{engine.reason}</p>}</td>
            </tr>)}</tbody></table>
          </div>}
          {latestResults.end_to_end && <div className="mt-4 grid gap-3 sm:grid-cols-3">
            <Metric label="End-to-end status" value={latestResults.end_to_end.state} detail="Offline replay measurement; not live sensor throughput" />
            <Metric label="End-to-end packet rate" value={fmt(latestResults.end_to_end.processing_packets_per_second)} detail="Shown only when every required stage was measured" />
            <Metric label="End-to-end processing Mbps" value={fmt(latestResults.end_to_end.processing_megabits_per_second)} detail="Offline processing throughput only" />
          </div>}
        </section>}

        <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
          <h2 className="text-lg font-semibold">Feature-wise performance</h2>
          {latestResults?.feature_wise ? <div className="mt-3 overflow-x-auto"><table className="w-full min-w-[700px] text-left text-xs"><thead className="text-white/40"><tr><th className="p-2">Feature</th><th className="p-2">Availability</th><th className="p-2">Persisted or measured values</th></tr></thead><tbody>
            {Object.entries(latestResults.feature_wise).map(([feature, metrics]) => <tr key={feature} className="border-t border-white/5 align-top"><td className="p-2 font-semibold">{feature}</td><td className="p-2">{metrics.state || 'UNAVAILABLE'}</td><td className="p-2 text-white/55">{Object.entries(metrics).filter(([key, value]) => key !== 'state' && key !== 'reason' && (typeof value !== 'object' || value?.availability)).map(([key, value]) => <span key={key} className="mr-3 inline-block">{key.replaceAll('_', ' ')}: {typeof value === 'object' ? measureValue(value) : typeof value === 'string' ? value : fmt(value, 0)}</span>)}{metrics.reason && <span className="text-white/35">{metrics.reason}</span>}</td></tr>)}
          </tbody></table></div> : <p className="mt-3 text-sm text-white/40">Feature-specific measurements are unavailable until a completed run exists.</p>}
        </section>

        <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="text-lg font-semibold">Benchmark history <span className="text-sm font-normal text-white/40">({totalRuns})</span></h2><span className="text-xs text-white/40">Page 1 · 50 most recent</span></div>
          <div className="mt-3 overflow-x-auto"><table className="w-full min-w-[850px] text-left text-xs"><thead className="text-white/40"><tr><th className="p-2">Source</th><th className="p-2">Feature / stages</th><th className="p-2">State</th><th className="p-2">Records</th><th className="p-2">Processing PPS</th><th className="p-2">Started</th><th className="p-2">Report</th></tr></thead><tbody>
            {history.map((run) => <tr key={run.run_id} className="border-t border-white/5"><td className="p-2"><span className={run.source_classification.startsWith('SYNTHETIC') ? 'text-amber-200' : 'text-cyan-100'}>{run.source_classification}</span><p className="mt-1 text-[10px] text-white/35">{run.capture_id || run.run_id.slice(0, 8)}</p></td><td className="p-2">{run.feature_code}<p className="mt-1 text-[10px] text-white/35">{(run.stages || []).join(', ')}</p></td><td className="p-2">{run.state}</td><td className="p-2">{fmt(run.results?.source_measurement?.records_processed ?? run.progress?.records_processed, 0)}</td><td className="p-2">{measureValue(run.results?.packet_processing?.processing_packets_per_second)}</td><td className="p-2">{time(run.started_at || run.created_at)}</td><td className="p-2">{run.state === 'COMPLETED' ? <div className="flex gap-2">{['json', 'csv', 'pdf'].map((format) => <button key={format} onClick={() => downloadReport(run.run_id, format)} title={`Export ${format}`} className="inline-flex items-center gap-1 rounded border border-white/10 px-2 py-1 text-cyan"><Download size={11} />{format.toUpperCase()}</button>)}</div> : '—'}</td></tr>)}
          </tbody></table>{!history.length && <p className="p-4 text-center text-sm text-white/40">NO_PERFORMANCE_DATA</p>}</div>
        </section>

        <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
          <h2 className="text-lg font-semibold">Compatible run comparison</h2>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <label className="min-w-56 flex-1 text-xs text-white/50">Baseline<select value={baselineId} onChange={(event) => setBaselineId(event.target.value)} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white"><option value="">Select completed run</option>{completed.map((run) => <option key={run.run_id} value={run.run_id}>{run.source_classification} · {run.run_id.slice(0, 8)}</option>)}</select></label>
            <label className="min-w-56 flex-1 text-xs text-white/50">Candidate<select value={candidateId} onChange={(event) => setCandidateId(event.target.value)} className="mt-1 w-full rounded border border-white/15 bg-black/40 px-3 py-2 text-sm text-white"><option value="">Select completed run</option>{completed.map((run) => <option key={run.run_id} value={run.run_id}>{run.source_classification} · {run.run_id.slice(0, 8)}</option>)}</select></label>
            <button disabled={busy || !baselineId || !candidateId} onClick={compareRuns} className="rounded-lg border border-cyan/30 px-4 py-2 text-sm text-cyan disabled:opacity-40">Compare</button>
          </div>
          {comparison && <div className="mt-4"><p className={`text-sm ${comparison.compatible ? 'text-emerald-200' : 'text-amber-200'}`}>{comparison.compatible ? 'Compatible workloads' : `Incompatible: ${(comparison.incompatibilities || []).join(', ')}`}</p><div className="mt-2 grid gap-2 md:grid-cols-3">{Object.entries(comparison.comparisons || {}).map(([name, item]) => <Metric key={name} label={name.replaceAll('_', ' ')} value={item.difference === null ? 'Unavailable' : fmt(item.difference)} detail={item.improvement_percent === null ? item.reason : `${fmt(item.improvement_percent)}% change`} />)}</div></div>}
        </section>

        <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4 text-xs leading-relaxed text-white/45">
          <h2 className="mb-2 text-sm font-semibold text-white/75">Measurement provenance and limitations</h2>
          <p>Offline capture runs read Feature 1 retained packet metadata; Feature 1 does not retain the original PCAP file, so parser/upload duration is unavailable. Feature 2 extraction runs are isolated. Feature 3–11 are read from persisted capture-correlated records and only expose latency where that module stored an actual timing. LIVE_CAPTURE samples existing counters and does not start a sensor. Receive bytes are not reported as processed bytes.</p>
          <p className="mt-2">Capture-time rate uses the observed packet timestamp span. Processing throughput uses a monotonic benchmark clock. Test fixture throughput is not a production capacity result. Queue wait time, some detector timings, database query breakdowns, and measurement overhead remain unavailable when existing instrumentation does not expose them.</p>
        </section>
      </div>
    </div>
  </AppShell>;
}
