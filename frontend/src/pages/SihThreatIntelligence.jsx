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
const TYPES = ['IPV4', 'IPV6', 'CIDR', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'JA3', 'JA3S', 'JA4'];
const PROVIDERS = ['threatfox', 'virustotal', 'abuseipdb', 'shodan'];
const box = 'rounded-xl border border-white/10 bg-[#091426]/80 p-4';
const input = 'rounded-lg border border-white/15 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-cyan/60';
const button = 'rounded-lg border border-cyan/30 bg-cyan/10 px-3 py-2 text-xs font-semibold text-cyan hover:bg-cyan/20 disabled:cursor-not-allowed disabled:opacity-40';
const value = (item) => item === null || item === undefined || item === '' ? 'Unavailable' : String(item);
const errorText = (error) => {
  const detail = error?.response?.data?.detail;
  if (detail && typeof detail === 'object' && !Array.isArray(detail)) return [detail.state, detail.code, detail.message].filter(Boolean).join(' | ') || 'Request failed.';
  if (Array.isArray(detail)) return detail.map((item) => `${(item.loc || []).filter((part) => part !== 'body').join('.') || 'request'}: ${item.msg}`).join(' · ');
  if (detail && typeof detail === 'object') return [detail.state, detail.code, detail.message].filter(Boolean).join(' · ') || 'Request failed.';
  return typeof detail === 'string' ? detail : error?.message || 'Request failed.';
};
const makeDraft = (config) => ({
  ...Object.fromEntries(CONFIG_FIELDS.map(([key]) => [key, String(config?.[key] ?? '')])),
  external_enrichment_enabled: config?.external_enrichment_enabled === true,
  external_provider_allowlist: Array.isArray(config?.external_provider_allowlist) ? config.external_provider_allowlist : [],
  external_ioc_allowlist: Array.isArray(config?.external_ioc_allowlist) ? config.external_ioc_allowlist : [],
  external_requests_per_minute: String(config?.external_requests_per_minute ?? ''),
});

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
  const [draft, setDraft] = useState(() => makeDraft(null));
  const [draftReady, setDraftReady] = useState(false);
  const [feeds, setFeeds] = useState([]);
  const [imports, setImports] = useState([]);
  const [iocs, setIocs] = useState({ items: [], total: 0 });
  const [correlations, setCorrelations] = useState({ items: [], total: 0 });
  const [jobs, setJobs] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [captureId, setCaptureId] = useState('');
  const [analysisMode, setAnalysisMode] = useState('PCAP_REPLAY');
  const [startAt, setStartAt] = useState('');
  const [endAt, setEndAt] = useState('');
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
  const [providerLookups, setProviderLookups] = useState([]);
  const [providerResults, setProviderResults] = useState({});
  const [providerPolicyStatus, setProviderPolicyStatus] = useState(null);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const requests = [
        api.get(`${PREFIX}/status`),
        api.get(`${PREFIX}/feeds`, { params: { limit: 50, offset: 0 } }),
        api.get(`${PREFIX}/iocs`, { params: { limit: 50, offset: iocOffset, ...(iocType ? { ioc_type: iocType } : {}), ...(iocSearch.trim() ? { search: iocSearch.trim() } : {}) } }),
        api.get(`${PREFIX}/correlations`, { params: { limit: 50, offset: corrOffset } }),
        api.get(`${PREFIX}/configuration`),
      ];
      if (admin) requests.push(
        api.get(`${PREFIX}/imports/history`, { params: { limit: 50, offset: 0 } }),
        api.get(`${PREFIX}/correlations/jobs`, { params: { limit: 50, offset: 0 } }),
        api.get('/unidirectional/captures', { params: { limit: 100 } }),
        api.get(`${PREFIX}/providers/lookups`, { params: { limit: 50 } }),
        api.get(`${PREFIX}/providers/status`),
      );
      const results = await Promise.all(requests);
      setStatus(results[0].data);
      setFeeds(results[1].data.items || []);
      setIocs(results[2].data);
      setCorrelations(results[3].data);
      const configResponse = results[4].data;
      setConfiguration(configResponse);
      if (admin) {
        setImports(results[5].data.items || []);
        setJobs(results[6].data.items || []);
        setCaptures((results[7].data.items || []).filter((item) => item.status === 'COMPLETED'));
        setProviderLookups(results[8].data.items || []);
        setProviderPolicyStatus(results[9].data);
        if (!draftReady && configResponse.configuration) {
          setDraft(makeDraft(configResponse.configuration));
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
    const rateText = String(draft.external_requests_per_minute ?? '').trim();
    if (rateText && !/^\d+$/.test(rateText)) errors.push('External provider requests per minute must be a whole number.');
    const requestRate = rateText ? Number(rateText) : 0;
    if (requestRate > 60) errors.push('External provider requests per minute cannot exceed 60.');
    if (draft.external_enrichment_enabled && requestRate < 1) errors.push('Set a positive provider request limit before enabling external enrichment.');
    if (draft.external_enrichment_enabled && !draft.external_provider_allowlist.length) errors.push('Select at least one external provider.');
    if (draft.external_enrichment_enabled && !draft.external_ioc_allowlist.length) errors.push('Select at least one explicit IOC allowlist entry.');
    payload.external_enrichment_enabled = draft.external_enrichment_enabled;
    payload.external_provider_allowlist = draft.external_provider_allowlist;
    payload.external_ioc_allowlist = draft.external_ioc_allowlist;
    payload.external_requests_per_minute = requestRate;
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
    if (analysisMode === 'HISTORICAL_ANALYSIS' && (!startAt || !endAt || new Date(endAt) <= new Date(startAt))) {
      setMessage('Historical analysis requires an end time after its start time.'); return;
    }
    setBusy(true);
    try {
      const body = { capture_id: captureId, analysis_mode: analysisMode };
      if (analysisMode === 'HISTORICAL_ANALYSIS') {
        body.start_at = new Date(startAt).toISOString();
        body.end_at = new Date(endAt).toISOString();
      }
      const result = await api.post(`${PREFIX}/correlations/run`, body);
      setMessage(`Correlation job ${result.data.job_id} queued in ${result.data.source_mode} mode. It reads retained metadata and does not contact monitored hosts.`);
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

  const toggleAllowedIoc = (iocId) => setDraft((current) => ({
    ...current,
    external_ioc_allowlist: current.external_ioc_allowlist.includes(iocId)
      ? current.external_ioc_allowlist.filter((item) => item !== iocId)
      : [...current.external_ioc_allowlist, iocId],
  }));

  const toggleProvider = (provider) => setDraft((current) => ({
    ...current,
    external_provider_allowlist: current.external_provider_allowlist.includes(provider)
      ? current.external_provider_allowlist.filter((item) => item !== provider)
      : [...current.external_provider_allowlist, provider],
  }));

  const requestProviderLookup = async (provider, iocId) => {
    setBusy(true);
    try {
      const result = await api.post(`${PREFIX}/providers/${encodeURIComponent(provider)}/lookup`, { ioc_id: iocId });
      setProviderResults((current) => ({ ...current, [iocId]: result.data }));
      setMessage(`${provider} response saved as source metadata. It is not a SentinelAI detection.`);
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  };

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 text-white sm:px-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div><p className="text-xs uppercase tracking-[0.25em] text-cyan/70">Feature 10</p>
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
        <p className="text-xs text-white/40">Automatic feed synchronization: disabled · external lookups: explicit administrator action only · missing reputation is not a malicious verdict.</p>
        <div className="flex flex-wrap gap-2">{Object.entries(status?.ioc_counts_by_type || {}).map(([type, count]) => <span key={type} className="rounded-full border border-white/10 px-2 py-1 text-xs text-white/60">{type}: {count}</span>)}</div>
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">{Object.entries((admin ? providerPolicyStatus : status?.provider_status)?.providers || {}).map(([provider, item]) => <div key={provider} className="rounded border border-white/10 px-3 py-2 text-xs"><span className="font-semibold text-white">{provider}</span><span className="ml-2 text-cyan">{item.state}</span><p className="mt-1 text-white/40">{item.last_verified_at ? `Last verified ${item.last_verified_at}` : item.credential_configured ? 'Credentials are present; provider access is not confirmed until a response is received.' : 'No verified provider response is available.'}</p></div>)}</div>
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
        <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-xs"><thead className="text-white/45"><tr><th className="p-2">Type</th><th className="p-2">Normalized IOC</th><th className="p-2">Sources</th><th className="p-2">Provenance</th>{admin && <th className="p-2">External action</th>}</tr></thead><tbody>
          {(iocs.items || []).map((item) => <tr key={item.ioc_id} className="border-t border-white/5 align-top"><td className="p-2">{item.ioc_type}</td><td className="break-all p-2 font-mono">{item.normalized_value}<span className="mt-1 block text-[9px] text-white/35">IOC {item.ioc_id}</span></td><td className="p-2">{item.source_count}</td><td className="p-2"><details><summary className="cursor-pointer text-cyan">View source records</summary><pre className="mt-2 max-w-xl overflow-auto whitespace-pre-wrap text-[10px] text-white/55">{JSON.stringify(item.sources, null, 2)}</pre></details></td>{admin && <td className="min-w-56 p-2"><label className="flex gap-2 text-[10px] text-white/55"><input type="checkbox" checked={draft.external_ioc_allowlist.includes(item.ioc_id)} onChange={() => toggleAllowedIoc(item.ioc_id)} />Allow this exact IOC for external lookup</label>{configuration?.configuration?.external_enrichment_enabled && configuration.configuration.external_ioc_allowlist?.includes(item.ioc_id) && <div className="mt-2 flex flex-wrap gap-1">{(configuration.configuration.external_provider_allowlist || []).map((provider) => <button key={provider} className={button} disabled={busy} onClick={() => requestProviderLookup(provider, item.ioc_id)}>Query {provider}</button>)}</div>}{providerResults[item.ioc_id] && <pre className="mt-2 max-w-sm overflow-auto whitespace-pre-wrap text-[9px] text-white/55">{JSON.stringify(providerResults[item.ioc_id], null, 2)}</pre>}</td>}</tr>)}
          {!iocs.items?.length && <tr><td className="p-3 text-white/45" colSpan={admin ? 5 : 4}>No IOC records match this view.</td></tr>}
        </tbody></table></div>
        <div className="flex items-center justify-between text-xs text-white/50"><span>{iocs.total || 0} indicators · page offset {iocOffset}</span><div className="flex gap-2"><button className={button} disabled={iocOffset === 0} onClick={() => setIocOffset(Math.max(0, iocOffset - 50))}>Previous</button><button className={button} disabled={iocOffset + 50 >= (iocs.total || 0)} onClick={() => setIocOffset(iocOffset + 50)}>Next</button></div></div>
      </Section>

      <Section title="5. Configuration">
        <p className="text-xs text-white/50">{configuration?.configuration_reason || configuration?.state || 'UNAVAILABLE'} · saved version {configuration?.configuration_version ?? 'Unavailable'} · updated {configuration?.configuration_updated_at || 'Unavailable'}. No feed schedule is created.</p>
        {configuration?.errors?.length > 0 && <ul className="list-disc pl-5 text-xs text-amber-100/70">{configuration.errors.map((error) => <li key={error}>{error}</li>)}</ul>}
        {!admin && configuration?.configuration && <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/55">{JSON.stringify(configuration.configuration, null, 2)}</pre>}
        {admin && <>
        <form onSubmit={updateConfig} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {CONFIG_FIELDS.map(([key, label]) => <label key={key} className="space-y-1 text-xs text-white/60">{label}<input className={`${input} block w-full`} type="number" min="1" step="1" required value={draft[key]} onChange={(event) => setDraft((current) => ({ ...current, [key]: event.target.value }))} /></label>)}
          <fieldset className="space-y-2 rounded border border-amber-300/20 p-3 sm:col-span-2 lg:col-span-4"><legend className="px-1 text-xs text-amber-100">Optional external enrichment policy · disabled by default</legend>
            <label className="flex items-center gap-2 text-xs text-white/65"><input type="checkbox" checked={draft.external_enrichment_enabled} onChange={(event) => setDraft((current) => ({ ...current, external_enrichment_enabled: event.target.checked }))} />Enable explicit external provider requests</label>
            <p className="text-[10px] text-white/45">Only selected exact IOC IDs may be sent. Private or non-global IPs, internal domains, URLs and CIDRs are blocked by the backend. A lookup occurs only after the administrator clicks a provider button.</p>
            <label className="block max-w-xs space-y-1 text-xs text-white/60">Maximum provider requests per minute<input className={`${input} block w-full`} type="number" min="0" max="60" step="1" value={draft.external_requests_per_minute} onChange={(event) => setDraft((current) => ({ ...current, external_requests_per_minute: event.target.value }))} /></label>
            <div className="flex flex-wrap gap-3">{PROVIDERS.map((provider) => <label key={provider} className="flex items-center gap-2 text-xs text-white/65"><input type="checkbox" checked={draft.external_provider_allowlist.includes(provider)} onChange={() => toggleProvider(provider)} />{provider}</label>)}</div>
          </fieldset>
          <button className={button} disabled={busy}>Save limits</button>
        </form>
        </>}
      </Section>

      {admin && <Section title="6. Correlation Execution">
        <p className="text-xs text-white/50">Correlation runs only after an explicit administrator action against retained capture metadata. It does not make network connections or read packet payloads.</p>
        <form className="flex flex-wrap gap-2" onSubmit={runCorrelation}>
          <select className={input} value={captureId} onChange={(event) => setCaptureId(event.target.value)} required><option value="">Select completed capture</option>{captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id} · {capture.flow_count} flows</option>)}</select>
          <select className={input} value={analysisMode} onChange={(event) => setAnalysisMode(event.target.value)}><option value="PCAP_REPLAY">PCAP_REPLAY</option><option value="HISTORICAL_ANALYSIS">HISTORICAL_ANALYSIS</option></select>
          {analysisMode === 'HISTORICAL_ANALYSIS' && <><label className="text-xs text-white/50">Start<input className={`${input} ml-2`} type="datetime-local" required value={startAt} onChange={(event) => setStartAt(event.target.value)} /></label><label className="text-xs text-white/50">End<input className={`${input} ml-2`} type="datetime-local" required value={endAt} onChange={(event) => setEndAt(event.target.value)} /></label></>}
          <button className={button} disabled={busy || !captures.length}><Activity size={14} className="mr-1 inline" />Run IOC correlation</button>
          <button type="button" className={button} disabled={busy || !configuration?.configuration} onClick={pruneRetention}>Run retention cleanup</button>
        </form>
        {jobs.map((job) => <article key={job.job_id} className="flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-2 text-xs">
          <span>{job.job_id} · {job.source_mode || 'SOURCE_UNAVAILABLE'} · {job.state} · {job.observations_evaluated} fields · {job.matches} matches · {job.no_matches} no match · {job.expired_matches} expired · {job.insufficient_data} insufficient{job.records_truncated ? ' · RECORD CAP REACHED' : ''}</span>
          {['QUEUED', 'RUNNING'].includes(job.state) && <button className={button} disabled={busy} onClick={() => cancelJob(job.job_id)}>Cancel</button>}
        </article>)}
      </Section>}

      {admin && <Section title="9. External Provider Request Audit">
        <p className="text-xs text-white/45">Audit rows contain provider, IOC ID, request state, timestamps and a response digest. Provider secrets, raw requests and full provider responses are not stored.</p>
        {providerLookups.length ? <div className="space-y-2">{providerLookups.map((item) => <article key={item.lookup_id} className="grid gap-1 border-t border-white/5 py-2 text-xs sm:grid-cols-[1fr_auto]"><span>{item.provider} · {item.state} · IOC {item.ioc_id || 'removed'}{item.from_cache ? ' · cache' : ''} · {item.error_code || 'response stored'}</span><span className="text-white/40">{item.requested_at}</span></article>)}</div> : <p className="text-xs text-white/45">No external provider lookup has been requested.</p>}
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

