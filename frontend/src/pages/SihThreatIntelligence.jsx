import { useCallback, useEffect, useState } from 'react';
import { Activity, Database, FileUp, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';

const PREFIX = '/unidirectional/threat-intelligence';
const CONFIG_FIELDS = [
  ['max_upload_bytes', 'Maximum upload size (bytes)'],
  ['max_records_per_import', 'Maximum records per import'],
  ['correlation_batch_size', 'Correlation batch size'],
  ['max_correlations_per_run', 'Maximum correlation records per run'],
  ['correlation_retention_days', 'Correlation retention (days)'],
  ['import_history_retention_days', 'Import history retention (days)'],
  ['invalid_ioc_retention_days', 'Invalid record retention (days)'],
  ['expired_ioc_retention_days', 'Expired IOC retention (days)'],
];
const TYPES = ['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'JA3', 'JA3S', 'JA4'];
const box = 'rounded-xl border border-white/10 bg-[#091426]/80 p-4';
const input = 'rounded-lg border border-white/15 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-cyan/60';
const button = 'rounded-lg border border-cyan/30 bg-cyan/10 px-3 py-2 text-xs font-semibold text-cyan hover:bg-cyan/20 disabled:cursor-not-allowed disabled:opacity-40';
const value = (item) => item === null || item === undefined || item === '' ? 'Unavailable' : String(item);
const errorText = (error) => {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => `${(item.loc || []).filter((part) => part !== 'body').join('.') || 'request'}: ${item.msg}`).join(' · ');
  return typeof detail === 'string' ? detail : error?.message || 'Request failed.';
};

function Metric({ label, value: metric, note }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wide text-white/45">{label}</p>
    <p className="mt-1 break-all text-lg font-semibold text-cyan">{value(metric)}</p>
    {note && <p className="mt-1 text-[10px] text-white/40">{note}</p>}
  </div>;
}

function Section({ title, children, action }) {
  return <section className={`${box} space-y-3`}>
    <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-display text-lg text-cyan">{title}</h2>{action}</div>
    {children}
  </section>;
}

export default function SihThreatIntelligence() {
  const { user } = useAuth();
  const admin = String(user?.role || '').toLowerCase() === 'admin';
  const [status, setStatus] = useState(null);
  const [configuration, setConfiguration] = useState(null);
  const [draft, setDraft] = useState(Object.fromEntries(CONFIG_FIELDS.map(([key]) => [key, ''])));
  const [draftReady, setDraftReady] = useState(false);
  const [feeds, setFeeds] = useState([]);
  const [imports, setImports] = useState([]);
  const [iocs, setIocs] = useState({ items: [], total: 0 });
  const [correlations, setCorrelations] = useState({ items: [], total: 0 });
  const [jobs, setJobs] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [captureId, setCaptureId] = useState('');
  const [iocType, setIocType] = useState('');
  const [iocSearch, setIocSearch] = useState('');
  const [iocOffset, setIocOffset] = useState(0);
  const [corrOffset, setCorrOffset] = useState(0);
  const [file, setFile] = useState(null);
  const [sourceName, setSourceName] = useState('');
  const [format, setFormat] = useState('AUTO');
  const [columnMapping, setColumnMapping] = useState('');
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const requests = [
        api.get(`${PREFIX}/status`),
        api.get(`${PREFIX}/feeds`, { params: { limit: 50, offset: 0 } }),
        api.get(`${PREFIX}/iocs`, { params: { limit: 50, offset: iocOffset, ...(iocType ? { ioc_type: iocType } : {}), ...(iocSearch.trim() ? { search: iocSearch.trim() } : {}) } }),
        api.get(`${PREFIX}/correlations`, { params: { limit: 50, offset: corrOffset } }),
      ];
      if (admin) requests.push(
        api.get(`${PREFIX}/configuration`),
        api.get(`${PREFIX}/imports/history`, { params: { limit: 50, offset: 0 } }),
        api.get(`${PREFIX}/correlations/jobs`, { params: { limit: 50, offset: 0 } }),
        api.get('/unidirectional/captures', { params: { limit: 100 } }),
      );
      const results = await Promise.all(requests);
      setStatus(results[0].data);
      setFeeds(results[1].data.items || []);
      setIocs(results[2].data);
      setCorrelations(results[3].data);
      if (admin) {
        const configResponse = results[4].data;
        setConfiguration(configResponse);
        setImports(results[5].data.items || []);
        setJobs(results[6].data.items || []);
        setCaptures((results[7].data.items || []).filter((item) => item.status === 'COMPLETED'));
        if (!draftReady && configResponse.configuration) {
          setDraft(Object.fromEntries(CONFIG_FIELDS.map(([key]) => [key, String(configResponse.configuration[key] ?? '')])));
          setDraftReady(true);
        } else if (!draftReady) setDraftReady(true);
      }
      setMessage('');
    } catch (error) {
      setMessage(errorText(error));
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [admin, corrOffset, draftReady, iocOffset, iocSearch, iocType]);

  useEffect(() => { load(false); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => load(true), 10000);
    return () => window.clearInterval(timer);
  }, [load]);

  const updateConfig = async (event) => {
    event.preventDefault();
    const errors = [];
    const payload = {};
    for (const [key, label] of CONFIG_FIELDS) {
      const text = String(draft[key] ?? '').trim();
      if (!/^\d+$/.test(text)) errors.push(`${label} must be a positive whole number.`);
      else if (Number(text) <= 0) errors.push(`${label} must be greater than zero.`);
      else payload[key] = Number(text);
    }
    if (errors.length) { setMessage(errors.join(' ')); return; }
    setBusy(true);
    try {
      const result = await api.put(`${PREFIX}/configuration`, payload);
      setConfiguration({ state: 'CONFIGURED', ...result.data });
      setMessage('Feature 10 limits saved from the administrator form.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const validateFile = async () => {
    if (!file) { setMessage('Select an intelligence file first.'); return; }
    setBusy(true); setMessage(''); setPreview(null);
    try {
      const data = new FormData();
      data.append('file', file);
      data.append('source_format', format);
      if (columnMapping.trim()) data.append('column_mapping', columnMapping.trim());
      const result = await api.post(`${PREFIX}/imports/validate`, data);
      setPreview(result.data);
      setMessage('Validation finished. Nothing has been imported yet.');
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const importFile = async () => {
    if (!file || !preview || !sourceName.trim()) { setMessage('Validate the selected file and supply its source name before importing.'); return; }
    setBusy(true); setMessage('');
    try {
      const data = new FormData();
      data.append('file', file);
      data.append('source_name', sourceName.trim());
      data.append('source_format', format);
      if (columnMapping.trim()) data.append('column_mapping', columnMapping.trim());
      const result = await api.post(`${PREFIX}/imports`, data);
      setMessage(`Import ${result.data.import_id} saved with state ${result.data.state}. Administrator approval and enablement are required before matching.`);
      setPreview(null); setFile(null); setSourceName('');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const approveFeed = async (feedId) => {
    setBusy(true);
    try { await api.post(`${PREFIX}/feeds/${encodeURIComponent(feedId)}/approve`); setMessage('Feed approved. Enable it explicitly to include its valid IOCs in correlation.'); await load(true); }
    catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const enableFeed = async (feed) => {
    setBusy(true);
    try { await api.patch(`${PREFIX}/feeds/${encodeURIComponent(feed.feed_id)}`, { enabled: !feed.enabled }); await load(true); }
    catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const deleteFeed = async (feedId) => {
    setBusy(true);
    try { await api.delete(`${PREFIX}/feeds/${encodeURIComponent(feedId)}`); setMessage('Feed removed. Source import history is retained.'); await load(true); }
    catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const runCorrelation = async (event) => {
    event.preventDefault();
    if (!captureId) { setMessage('Select a completed capture before running correlation.'); return; }
    setBusy(true);
    try {
      const result = await api.post(`${PREFIX}/correlations/run`, { capture_id: captureId });
      setMessage(`Correlation job ${result.data.job_id} queued. It reads retained metadata and does not contact monitored hosts.`);
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const cancelJob = async (jobId) => {
    setBusy(true);
    try { await api.post(`${PREFIX}/correlations/jobs/${encodeURIComponent(jobId)}/cancel`, { reason: 'Administrator requested cancellation from the Feature 10 page.' }); await load(true); }
    catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  const pruneRetention = async () => {
    setBusy(true);
    try { const result = await api.post(`${PREFIX}/retention/prune`); setMessage(`Retention cleanup completed: ${JSON.stringify(result.data)}`); await load(true); }
    catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 text-white sm:px-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div><p className="text-xs uppercase tracking-[0.25em] text-cyan/70">SIH26145 · Feature 10</p>
          <h1 className="mt-2 flex items-center gap-3 font-display text-3xl"><Database className="text-cyan" />Threat Intelligence & IOC Correlation</h1>
          <p className="mt-2 max-w-3xl text-sm text-white/55">Local imported indicators are compared with observed metadata. A match confirms equality with an imported source record; it does not prove compromise.</p>
        </div>
        <button className={button} onClick={() => load(false)} disabled={loading}><RefreshCw size={14} className="mr-1 inline" />Refresh</button>
      </header>

      {message && <div role="status" className="rounded-lg border border-amber-400/25 bg-amber-400/10 p-3 text-sm text-amber-100">{message}</div>}
      {!status && loading && <p className="text-sm text-white/50">Loading threat intelligence status…</p>}

      <Section title="1. Intelligence Overview">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <Metric label="Intelligence state" value={status?.state || 'INTELLIGENCE_UNAVAILABLE'} />
          <Metric label="Valid imported IOCs" value={status?.total_valid_imported_iocs} />
          <Metric label="Expired IOCs" value={status?.expired_ioc_count} />
          <Metric label="Invalid IOCs" value={status?.invalid_ioc_count} />
          <Metric label="Actual correlations" value={status?.correlation_count} />
          <Metric label="Confirmed IOC matches" value={status?.matched_ioc_count} />
          <Metric label="Last successful import" value={status?.last_successful_import_at} />
          <Metric label="Approved enabled feeds" value={status?.enabled_approved_feed_count} />
        </div>
        {status?.state === 'NO_INTELLIGENCE_IMPORTED' && <p className="text-sm text-amber-200">NO_INTELLIGENCE_IMPORTED · upload and review an offline source to begin.</p>}
        {status?.state === 'INTELLIGENCE_UNAVAILABLE' && <p className="text-sm text-amber-200">INTELLIGENCE_UNAVAILABLE · no approved, enabled, unexpired IOC source is available.</p>}
        <p className="text-xs text-white/40">Outbound feed requests: {status?.outbound_feed_requests_enabled === false ? 'disabled' : 'unavailable'} · missing reputation is not a malicious verdict.</p>
        <div className="flex flex-wrap gap-2">{Object.entries(status?.ioc_counts_by_type || {}).map(([type, count]) => <span key={type} className="rounded-full border border-white/10 px-2 py-1 text-xs text-white/60">{type}: {count}</span>)}</div>
      </Section>

      <Section title="2. Imported Feeds">
        {feeds.length ? <div className="space-y-2">{feeds.map((feed) => <article key={feed.feed_id} className="grid gap-2 rounded-lg border border-white/10 bg-black/20 p-3 md:grid-cols-[1fr_auto]">
          <div><p className="text-sm font-semibold">{feed.source_name} <span className="ml-2 text-xs text-white/45">{feed.source_format} · {feed.state}{feed.enabled ? ' · ENABLED' : ''}</span></p>
            <p className="mt-1 text-xs text-white/45">{feed.valid_record_count} valid records · {feed.invalid_record_count} invalid · {feed.unique_ioc_count} distinct IOCs · imported {value(feed.imported_at)}</p>
            {feed.error_summary?.length > 0 && <p className="mt-1 text-xs text-amber-200">{feed.error_summary.slice(0, 3).join(' · ')}</p>}</div>
          {admin && <div className="flex flex-wrap items-start gap-2">
            {feed.state === 'PENDING_REVIEW' && <button className={button} disabled={busy} onClick={() => approveFeed(feed.feed_id)}>Approve</button>}
            {feed.state === 'APPROVED' && <button className={button} disabled={busy} onClick={() => enableFeed(feed)}>{feed.enabled ? 'Disable' : 'Enable'}</button>}
            <button className={`${button} border-rose-400/30 text-rose-200`} disabled={busy} onClick={() => deleteFeed(feed.feed_id)}>Remove feed</button>
          </div>}
        </article>)}</div> : <p className="text-sm text-white/45">No approved feeds are visible yet.</p>}
      </Section>

      {admin && <Section title="3. IOC Import">
        <p className="text-xs text-white/50">Offline STIX 2.x bundle JSON, JSON IOC arrays, or CSV with explicit column mapping. Import is pending review and disabled until you approve and enable it. TAXII retrieval and automatic synchronization are not configured.</p>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="space-y-1 text-xs text-white/60">Source name<input className={`${input} block w-full`} value={sourceName} onChange={(event) => setSourceName(event.target.value)} maxLength={255} /></label>
          <label className="space-y-1 text-xs text-white/60">Format<select className={`${input} block w-full`} value={format} onChange={(event) => { setFormat(event.target.value); setPreview(null); }}><option>AUTO</option><option>STIX</option><option>JSON</option><option>CSV</option></select></label>
          <label className="space-y-1 text-xs text-white/60 md:col-span-2">Intelligence file<input className={`${input} block w-full`} type="file" accept=".json,.stix,.csv" onChange={(event) => { setFile(event.target.files?.[0] || null); setPreview(null); }} /></label>
          <label className="space-y-1 text-xs text-white/60 md:col-span-2">CSV column mapping JSON<textarea className={`${input} block min-h-20 w-full font-mono`} value={columnMapping} onChange={(event) => { setColumnMapping(event.target.value); setPreview(null); }} placeholder={'{"value":"indicator","ioc_type":"type","source_reference":"reference","confidence":"confidence"}'} /></label>
        </div>
        <div className="flex flex-wrap gap-2"><button className={button} disabled={busy || !file} onClick={validateFile}><FileUp size={14} className="mr-1 inline" />Validate file</button><button className={button} disabled={busy || !preview || !sourceName.trim()} onClick={importFile}>Import and retain provenance</button></div>
        {preview && <div className="rounded-lg border border-white/10 bg-black/25 p-3 text-xs">
          <p>{preview.source_format}: {preview.record_count} records, {preview.valid_record_count} valid, {preview.invalid_record_count} invalid, {preview.unique_valid_ioc_count} unique IOCs.</p>
          <div className="mt-2 max-h-48 overflow-auto">{preview.preview.map((item) => <div key={item.record_index} className="grid gap-1 border-t border-white/5 py-2 sm:grid-cols-[90px_90px_1fr_1fr]">
            <span>{item.record_index + 1}: {item.validity_status}</span><span>{item.ioc_type || item.raw_ioc_type || 'UNKNOWN'}</span><span className="break-all">{item.normalized_value || item.original_value || 'No value'}</span><span className="text-amber-200">{item.parsing_error || `source confidence: ${value(item.source_confidence)}`}</span>
          </div>)}</div>
        </div>}
      </Section>}

      <Section title="4. IOC Repository" action={<form className="flex flex-wrap gap-2" onSubmit={(event) => { event.preventDefault(); setIocOffset(0); load(false); }}>
        <select className={input} value={iocType} onChange={(event) => { setIocType(event.target.value); setIocOffset(0); }}><option value="">All types</option>{TYPES.map((type) => <option key={type}>{type}</option>)}</select>
        <input className={input} value={iocSearch} onChange={(event) => setIocSearch(event.target.value)} placeholder="Search indicator" maxLength={255} />
        <button className={button}><Search size={14} className="inline" /> Search</button>
      </form>}>
        <div className="overflow-x-auto"><table className="w-full min-w-[650px] text-left text-xs"><thead className="text-white/45"><tr><th className="p-2">Type</th><th className="p-2">Normalized IOC</th><th className="p-2">Sources</th><th className="p-2">Provenance</th></tr></thead><tbody>
          {(iocs.items || []).map((item) => <tr key={item.ioc_id} className="border-t border-white/5"><td className="p-2">{item.ioc_type}</td><td className="break-all p-2 font-mono">{item.normalized_value}</td><td className="p-2">{item.source_count}</td><td className="p-2"><details><summary className="cursor-pointer text-cyan">View source records</summary><pre className="mt-2 max-w-xl overflow-auto whitespace-pre-wrap text-[10px] text-white/55">{JSON.stringify(item.sources, null, 2)}</pre></details></td></tr>)}
          {!iocs.items?.length && <tr><td className="p-3 text-white/45" colSpan="4">No IOC records match this view.</td></tr>}
        </tbody></table></div>
        <div className="flex items-center justify-between text-xs text-white/50"><span>{iocs.total || 0} indicators · page offset {iocOffset}</span><div className="flex gap-2"><button className={button} disabled={iocOffset === 0} onClick={() => setIocOffset(Math.max(0, iocOffset - 50))}>Previous</button><button className={button} disabled={iocOffset + 50 >= (iocs.total || 0)} onClick={() => setIocOffset(iocOffset + 50)}>Next</button></div></div>
      </Section>

      {admin && <Section title="5. Configuration">
        <p className="text-xs text-white/50">{configuration?.state || 'UNCONFIGURED'} · limits are administrator supplied. No feed schedule or outbound integration is created.</p>
        <form onSubmit={updateConfig} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {CONFIG_FIELDS.map(([key, label]) => <label key={key} className="space-y-1 text-xs text-white/60">{label}<input className={`${input} block w-full`} type="number" min="1" step="1" required value={draft[key]} onChange={(event) => setDraft((current) => ({ ...current, [key]: event.target.value }))} /></label>)}
          <button className={button} disabled={busy}>Save limits</button>
        </form>
      </Section>}

      {admin && <Section title="6. Correlation Execution">
        <p className="text-xs text-white/50">Correlation runs only after an explicit administrator action against retained capture metadata. It does not make network connections or read packet payloads.</p>
        <form className="flex flex-wrap gap-2" onSubmit={runCorrelation}>
          <select className={input} value={captureId} onChange={(event) => setCaptureId(event.target.value)} required><option value="">Select completed capture</option>{captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id} · {capture.flow_count} flows</option>)}</select>
          <button className={button} disabled={busy || !captures.length}><Activity size={14} className="mr-1 inline" />Run IOC correlation</button>
          <button type="button" className={button} disabled={busy || !configuration?.configuration} onClick={pruneRetention}>Run retention cleanup</button>
        </form>
        {jobs.map((job) => <article key={job.job_id} className="flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-2 text-xs">
          <span>{job.job_id} · {job.state} · {job.observations_evaluated} fields · {job.matches} matches · {job.no_matches} no match · {job.expired_matches} expired · {job.insufficient_data} insufficient{job.records_truncated ? ' · RECORD CAP REACHED' : ''}</span>
          {['QUEUED', 'RUNNING'].includes(job.state) && <button className={button} disabled={busy} onClick={() => cancelJob(job.job_id)}>Cancel</button>}
        </article>)}
      </Section>}

      <Section title="7. Correlation Results" action={<button className={button} onClick={() => setCorrOffset(0)}>Latest results</button>}>
        <div className="overflow-x-auto"><table className="w-full min-w-[780px] text-left text-xs"><thead className="text-white/45"><tr><th className="p-2">Status</th><th className="p-2">IOC</th><th className="p-2">Observed value</th><th className="p-2">Source module</th><th className="p-2">Capture / flow</th><th className="p-2">Evidence</th></tr></thead><tbody>
          {(correlations.items || []).map((item) => <tr key={item.correlation_id} className="border-t border-white/5 align-top"><td className="p-2">{item.match_status}</td><td className="p-2">{value(item.ioc_type)}</td><td className="break-all p-2 font-mono">{value(item.matched_observed_value)}</td><td className="p-2">{item.source_module}</td><td className="break-all p-2">{item.capture_id}<br />{value(item.flow_id || item.incident_reference)}</td><td className="p-2"><details><summary className="cursor-pointer text-cyan">Evidence and provenance</summary><pre className="mt-2 max-w-xl overflow-auto whitespace-pre-wrap text-[10px] text-white/55">{JSON.stringify({ evidence: item.evidence, sources: item.intelligence_source, source_confidence: item.source_confidence }, null, 2)}</pre></details></td></tr>)}
          {!correlations.items?.length && <tr><td className="p-3 text-white/45" colSpan="6">No correlation results have been recorded.</td></tr>}
        </tbody></table></div>
        <div className="flex items-center justify-between text-xs text-white/50"><span>{correlations.total || 0} results · page offset {corrOffset}</span><div className="flex gap-2"><button className={button} disabled={corrOffset === 0} onClick={() => setCorrOffset(Math.max(0, corrOffset - 50))}>Previous</button><button className={button} disabled={corrOffset + 50 >= (correlations.total || 0)} onClick={() => setCorrOffset(corrOffset + 50)}>Next</button></div></div>
      </Section>

      {admin && <Section title="8. Import History">
        {imports.length ? imports.map((item) => <article key={item.import_id} className="grid gap-1 border-t border-white/5 py-2 text-xs sm:grid-cols-[1fr_auto]">
          <span>{item.source_name} · {item.source_format} · {item.state} · {item.valid_record_count} valid / {item.invalid_record_count} invalid</span><span className="text-white/45">{item.imported_at}</span>
          {item.errors?.length > 0 && <span className="text-amber-200 sm:col-span-2">{item.errors.slice(0, 3).join(' · ')}</span>}
        </article>) : <p className="text-sm text-white/45">No import history is available.</p>}
      </Section>}

      <div className="flex items-center gap-2 text-[10px] text-white/35"><ShieldCheck size={13} />Local intelligence correlation only. Software status does not prove physical one-way isolation.</div>
    </main>
  </AppShell>;
}

