import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Beaker, CheckCircle2, CircleDashed, LoaderCircle, Play, RefreshCw, RotateCcw, Square, Trash2 } from 'lucide-react';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';

const DEMOS = [
  ['Passive Traffic Ingestion', 'Read and parse a harmless offline PCAP with TCP, UDP, ICMP, IPv4, IPv6 and DNS metadata.'],
  ['Network Feature Extraction', 'Build actual flow records, timing, protocol, byte and configured-CIDR direction features.'],
  ['DDoS Detection', 'Evaluate a bounded, timestamped SYN fixture with the existing historical detector.'],
  ['Reconnaissance Detection', 'Evaluate TCP port, horizontal host and UDP exploration patterns.'],
  ['Botnet C2 Detection', 'Measure repeated communication intervals and periodicity indicators.'],
  ['DGA / DNS Detection', 'Parse reserved .example DNS questions and evaluate existing DNS rules offline.'],
  ['Encrypted Traffic Analysis', 'Parse a visible TLS ClientHello and QUIC header metadata without decryption.'],
  ['Data Exfiltration Detection', 'Evaluate outbound transfer observations against isolated demo CIDRs and thresholds.'],
  ['Hybrid AI/ML Engine', 'Train and assess the supported model pipeline on deterministic Feature 2 vectors.'],
  ['Threat Intelligence', 'Parse and normalize an offline IOC document, including a non-match and expired item.'],
  ['Incident Management', 'Correlate fixture alerts and exercise isolated incident evidence, assignment, notes and audit.'],
  ['Performance Evaluation', 'Measure a bounded fixture processing stage with the existing benchmark helpers.'],
  ['One-Way Safety Verification', 'Run read-only source inspection; hardware remains NOT_VERIFIED.'],
];

const STATUS_STYLE = {
  NOT_RUN: 'border-white/10 bg-white/5 text-white/45', READY: 'border-cyan/30 bg-cyan/10 text-cyan',
  RUNNING: 'border-amber-300/30 bg-amber-300/10 text-amber-200', PASSED: 'border-emerald-300/30 bg-emerald-300/10 text-emerald-200',
  FAILED: 'border-rose-300/30 bg-rose-300/10 text-rose-200', CANCELLED: 'border-white/15 bg-white/5 text-white/60',
  BLOCKED: 'border-orange-300/30 bg-orange-300/10 text-orange-200',
};

const statusIcon = (value) => value === 'RUNNING' ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
  : value === 'PASSED' ? <CheckCircle2 className="h-3.5 w-3.5" />
    : value === 'FAILED' || value === 'BLOCKED' ? <AlertTriangle className="h-3.5 w-3.5" />
      : <CircleDashed className="h-3.5 w-3.5" />;

function StatusBadge({ value = 'NOT_RUN' }) {
  return <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold tracking-wider ${STATUS_STYLE[value] || STATUS_STYLE.NOT_RUN}`}>
    {statusIcon(value)}{value.replaceAll('_', ' ')}
  </span>;
}

function readable(value) {
  if (value === null || value === undefined) return 'Unavailable';
  if (typeof value === 'object') return JSON.stringify(value, null, 2);
  return String(value);
}

export default function FeatureDemos() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [state, setState] = useState(null);
  const [activeJob, setActiveJob] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const { data } = await api.get('/unidirectional/demos/state');
      setState(data);
      if (data.active_job_id) {
        const { data: job } = await api.get(`/unidirectional/demos/runs/${data.active_job_id}`);
        setActiveJob(job);
      } else setActiveJob(null);
      setError('');
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || requestError?.message || 'Demonstration state could not be loaded.');
    }
  }, []);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!state?.active_job_id) return undefined;
    const timer = window.setInterval(() => { void load(); }, 1000);
    return () => window.clearInterval(timer);
  }, [state?.active_job_id, load]);

  const start = useCallback(async (featureNumber = null) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const { data } = await api.post('/unidirectional/demos/runs', { feature_number: featureNumber });
      setActiveJob(data);
      setNotice(featureNumber ? `Feature ${featureNumber} example started.` : 'All 13 examples started in sequence.');
      await load();
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || requestError?.message || 'The demonstration could not be started.');
    } finally { setBusy(false); }
  }, [load]);

  const cancel = useCallback(async () => {
    if (!activeJob?.job_id) return;
    setBusy(true);
    try {
      const { data } = await api.post(`/unidirectional/demos/runs/${activeJob.job_id}/cancel`);
      setActiveJob(data);
      setNotice('Cancellation requested. The isolated worker has been stopped.');
      await load();
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || requestError?.message || 'Cancellation failed.');
    } finally { setBusy(false); }
  }, [activeJob, load]);

  const clear = useCallback(async () => {
    setBusy(true);
    try {
      const { data } = await api.delete('/unidirectional/demos/results');
      setNotice(`${data.cleared_demo_runs} demonstration history entries cleared. Operational data was untouched.`);
      setExpanded(null);
      await load();
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || requestError?.message || 'Demo results could not be cleared.');
    } finally { setBusy(false); }
  }, [load]);

  const latest = useMemo(() => new Map((state?.features || []).map((item) => [item.feature_number, item.latest_run])), [state]);
  const jobRows = useMemo(() => new Map((activeJob?.features || []).map((item) => [item.feature_number, item])), [activeJob]);
  const completedCount = activeJob?.features?.filter((item) => ['PASSED', 'FAILED', 'BLOCKED', 'CANCELLED'].includes(item.status)).length || 0;
  const overallProgress = activeJob?.run_all
    ? activeJob.progress_percent || 0
    : (jobRows.get(activeJob?.feature_number)?.progress_percent || 0);

  return <AppShell>
    <div className="mx-auto max-w-7xl space-y-6 p-4 md:p-8">
      <section className="overflow-hidden rounded-2xl border border-cyan/20 bg-gradient-to-br from-cyan/10 via-slate-950 to-violet-950/30 p-5 md:p-7">
        <div className="flex flex-wrap items-start justify-between gap-5">
          <div className="max-w-3xl">
            <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-amber-300/30 bg-amber-300/10 px-3 py-1.5 text-[10px] font-bold tracking-[0.2em] text-amber-100">
              <Beaker className="h-4 w-4" /> DEMONSTRATION MODE · SYNTHETIC FIXTURES
            </div>
            <h1 className="text-2xl font-semibold text-white md:text-3xl">Feature Demonstration Center</h1>
            <p className="mt-2 text-sm leading-6 text-white/60">Run the existing security feature processors against bounded offline fixtures. Each run uses a temporary workspace and isolated SQLite database. Results cannot become live alerts, incidents, models, IOC intelligence, benchmarks or safety reports.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button onClick={() => void load()} disabled={busy} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-sm text-white/75 hover:bg-white/5 disabled:opacity-40">
              <RefreshCw className="h-4 w-4" /> Refresh
            </button>
            {isAdmin && activeJob?.status === 'RUNNING' && <button onClick={() => void cancel()} disabled={busy} className="inline-flex items-center gap-2 rounded-lg border border-amber-300/30 bg-amber-300/10 px-3 py-2 text-sm text-amber-100 disabled:opacity-40">
              <Square className="h-4 w-4" /> Cancel
            </button>}
            {isAdmin && <>
              <button onClick={() => void start(null)} disabled={busy || Boolean(state?.active_job_id)} className="inline-flex items-center gap-2 rounded-lg bg-cyan px-4 py-2 text-sm font-bold text-slate-950 hover:bg-cyan/80 disabled:opacity-40">
                <Play className="h-4 w-4" /> Run All Examples
              </button>
              <button onClick={() => void clear()} disabled={busy || Boolean(state?.active_job_id)} className="inline-flex items-center gap-2 rounded-lg border border-rose-300/25 px-3 py-2 text-sm text-rose-200 hover:bg-rose-300/10 disabled:opacity-40">
                <Trash2 className="h-4 w-4" /> Clear Demo Data
              </button>
            </>}
          </div>
        </div>
        {activeJob?.status === 'RUNNING' && <div className="mt-5 rounded-xl border border-white/10 bg-black/20 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-white/70">
            <span className="inline-flex items-center gap-2"><LoaderCircle className="h-4 w-4 animate-spin text-cyan" />
              {activeJob.run_all ? `Run All · ${completedCount} of 13 examples completed` : `Feature ${activeJob.current_feature || activeJob.feature_number} is running`}
            </span>
            <span>{overallProgress}%</span>
          </div>
          <div className="mt-2 h-2 overflow-hidden rounded-full bg-white/10"><div className="h-full rounded-full bg-cyan transition-all" style={{ width: `${overallProgress}%` }} /></div>
          {activeJob.current_feature && <p className="mt-2 text-[11px] text-white/45">Current example: Feature {activeJob.current_feature}</p>}
        </div>}
        {error && <div role="alert" className="mt-4 rounded-lg border border-rose-300/20 bg-rose-300/10 px-4 py-3 text-sm text-rose-100">{error}</div>}
        {notice && <div role="status" className="mt-4 rounded-lg border border-emerald-300/20 bg-emerald-300/10 px-4 py-3 text-sm text-emerald-100">{notice}</div>}
        {!isAdmin && <p className="mt-4 rounded-lg border border-white/10 bg-black/20 px-4 py-3 text-xs text-white/55">Analyst view is read-only. Administrator authorization is required to start, cancel or clear demonstrations.</p>}
      </section>

      <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {DEMOS.map(([name, description], index) => {
          const number = index + 1;
          const current = jobRows.get(number);
          const last = current?.status && current.status !== 'NOT_RUN' ? current : latest.get(number);
          const status = current?.status === 'RUNNING' ? 'RUNNING' : last?.status || 'NOT_RUN';
          const result = current?.result || last?.result;
          const isOpen = expanded === number;
          return <article key={number} className="flex min-h-[250px] flex-col rounded-xl border border-white/10 bg-slate-950/70 p-4 shadow-lg shadow-black/10">
            <div className="flex items-start justify-between gap-3">
              <div><p className="text-[10px] font-bold tracking-[0.18em] text-cyan">FEATURE {String(number).padStart(2, '0')}</p>
                <h2 className="mt-1 text-base font-semibold text-white">{name}</h2></div>
              <StatusBadge value={status} />
            </div>
            <p className="mt-3 min-h-[48px] text-xs leading-5 text-white/55">{description}</p>
            <div className="mt-3 rounded-lg border border-white/5 bg-black/20 p-3 text-[11px] text-white/45">
              {current?.status === 'RUNNING' ? current.stage || 'Executing existing feature service…'
                : result?.result?.result?.summary || result?.result?.summary || current?.error || last?.error || 'Ready · no example has run yet'}
            </div>
            <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-4">
              <span className="text-[10px] text-white/35">{last?.source_type || 'SYNTHETIC_FIXTURE'}</span>
              <div className="flex gap-2">
                {result && <button onClick={() => setExpanded(isOpen ? null : number)} className="rounded-lg border border-white/15 px-3 py-2 text-xs text-white/70 hover:bg-white/5">{isOpen ? 'Hide evidence' : 'Evidence'}</button>}
                {isAdmin && <button onClick={() => void start(number)} disabled={busy || Boolean(state?.active_job_id)} className="inline-flex items-center gap-1.5 rounded-lg border border-cyan/30 bg-cyan/10 px-3 py-2 text-xs font-semibold text-cyan hover:bg-cyan/15 disabled:opacity-35">
                  {last?.status ? <RotateCcw className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}{last?.status ? 'Run again' : 'Run example'}
                </button>}
              </div>
            </div>
            {isOpen && <details open className="mt-3 rounded-lg border border-white/10 bg-black/30 p-3">
              <summary className="cursor-pointer text-xs font-semibold text-white/75">Actual result and evidence · {result?.source_type || 'SYNTHETIC_FIXTURE'}</summary>
              <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words text-[10px] leading-4 text-white/60">{readable(result)}</pre>
            </details>}
          </article>;
        })}
      </section>

      <section className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
        <div className="flex items-center justify-between gap-3"><h2 className="font-semibold text-white">Recent demonstration history</h2><span className="text-xs text-white/40">{state?.history?.length || 0} retained · in-memory demo namespace</span></div>
        {state?.history?.length ? <div className="mt-3 divide-y divide-white/5">{state.history.slice(0, 20).map((entry) => <div key={entry.run_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
          <span className="text-white/75">Feature {entry.feature_number} · {entry.summary}</span><span className="flex items-center gap-2"><StatusBadge value={entry.status} /><time className="text-white/35">{entry.completed_at ? new Date(entry.completed_at).toLocaleString() : 'Running'}</time></span>
        </div>)}</div> : <p className="mt-3 text-xs text-white/45">No demonstration examples have been executed in this session.</p>}
      </section>
    </div>
  </AppShell>;
}
