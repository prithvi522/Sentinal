import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import AppShell from '../components/AppShell';
import { DashboardPanel } from '../components/RoleDashboardComponents';
import { createAlertsSocket } from '../lib/socket';
import { loadDetectionEvents } from '../lib/roleDashboard';

const severityTone = { CRITICAL: 'text-rose-200', HIGH: 'text-orange-200', MEDIUM: 'text-amber-100', LOW: 'text-cyan-100' };

export default function AnalystSecurityAlerts() {
  const [feed, setFeed] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);

  const load = useCallback(async () => {
    try { setFeed(await loadDetectionEvents(100)); setError(''); }
    catch (requestError) { setError(requestError?.message || 'Alert history is unavailable.'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 15000); const socket = createAlertsSocket((event) => { if (['unidirectional_alert', 'threat_alert', 'incident_update'].includes(event?.channel)) void load(); }); return () => { window.clearInterval(timer); socket.safeClose(); }; }, [load]);
  const categories = [...new Set((feed?.items || []).map((item) => item.dashboard_category).filter(Boolean))].sort();
  const items = useMemo(() => {
    const query = search.trim().toLowerCase();
    return (feed?.items || []).filter((item) => (!severity || item.dashboard_severity === severity) && (!category || item.dashboard_category === category) && (!query || [item.dashboard_category, item.dashboard_source, item.dashboard_flow, item.dashboard_source_ip, item.dashboard_destination_ip, item.dashboard_capture].some((value) => String(value || '').toLowerCase().includes(query))));
  }, [feed, severity, category, search]);

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-cyan-300/20 bg-cyan-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-cyan-100/65">Analyst workspace · Features 3–10</p><h1 className="mt-2 font-display text-3xl text-cyan-100">Security Alerts</h1><p className="mt-2 text-sm text-white/60">Records are loaded from detector history and intelligence correlation APIs. No demo or simulated source is included in this list.</p><div className="mt-4 flex flex-wrap gap-2"><button type="button" onClick={() => void load()} disabled={loading} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-xs text-white/80 disabled:opacity-40"><RefreshCw size={14} className={loading ? 'animate-spin' : ''}/>Refresh records</button><Link to="/analyst/incidents" className="rounded-lg border border-cyan-300/25 px-3 py-2 text-xs text-cyan-100">Open incident queue</Link></div></header>
    {error && <p role="alert" className="rounded-lg border border-amber-300/20 p-3 text-sm text-amber-100">{error}</p>}
    <DashboardPanel title="Filters" subtitle={`${feed?.availableCount ?? 0}/${feed?.sources?.length ?? 0} history sources available · fetched records: ${feed ? feed.items.length : 'UNAVAILABLE'}`}>
      <div className="grid gap-3 md:grid-cols-3"><label className="text-xs text-white/50">Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)} className="mt-1 w-full rounded-lg border border-white/15 bg-[#071522] p-2 text-sm text-white"><option value="">All severities</option>{['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNAVAILABLE'].map((item) => <option key={item}>{item}</option>)}</select></label><label className="text-xs text-white/50">Detection category<select value={category} onChange={(event) => setCategory(event.target.value)} className="mt-1 w-full rounded-lg border border-white/15 bg-[#071522] p-2 text-sm text-white"><option value="">All categories</option>{categories.map((item) => <option key={item}>{item}</option>)}</select></label><label className="text-xs text-white/50">Search flow, endpoint, capture or category<input value={search} onChange={(event) => setSearch(event.target.value)} className="mt-1 w-full rounded-lg border border-white/15 bg-black/25 p-2 text-sm text-white" /></label></div>
    </DashboardPanel>
    <DashboardPanel title="Detection Records" subtitle={feed?.allAvailable ? 'NO_ALERTS_AVAILABLE is shown only when all supported history endpoints return successfully with no records.' : 'Unavailable sources are reported separately; their missing records are not treated as zero.'}>
      {loading && !feed ? <p className="text-sm text-white/50">Loading detector history…</p> : items.length ? <div className="space-y-2">{items.map((item) => <article key={item.dashboard_id} className="rounded-xl border border-white/10 bg-black/20 p-3"><div className="flex flex-wrap items-start justify-between gap-3"><div><p className="font-semibold text-white">{item.dashboard_category}</p><p className="mt-1 text-xs text-white/45">{item.dashboard_source} · {item.dashboard_time || 'Time unavailable'} · {item.source_type || 'Provenance unavailable'}</p></div><span className={`text-xs font-semibold ${severityTone[item.dashboard_severity] || 'text-white/60'}`}>{item.dashboard_severity}</span></div><div className="mt-3 grid gap-1 text-xs text-white/55 sm:grid-cols-2"><p>Source: {item.dashboard_source_ip || 'Unavailable'}</p><p>Destination: {item.dashboard_destination_ip || 'Unavailable'}</p><p>Flow: {item.dashboard_flow || 'Unavailable'}</p><p>Capture: {item.dashboard_capture || 'Unavailable'}</p></div><div className="mt-3 flex flex-wrap gap-3 text-xs"><button type="button" onClick={() => setSelected(selected?.dashboard_id === item.dashboard_id ? null : item)} className="text-cyan-100 underline">{selected?.dashboard_id === item.dashboard_id ? 'Hide supporting evidence' : 'Inspect evidence'}</button><Link to={item.dashboard_path} className="text-cyan-100 underline">Open detector details</Link><Link to="/analyst/investigation" className="text-cyan-100 underline">Investigate incidents</Link></div>{selected?.dashboard_id === item.dashboard_id && <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-white/10 bg-black/30 p-3 text-xs text-white/60">{JSON.stringify(item.dashboard_evidence || item, null, 2)}</pre>}</article>)}</div> : feed?.allAvailable ? <p className="text-sm text-white/50">NO_ALERTS_AVAILABLE</p> : <p className="text-sm text-white/50">No records in the available detector responses. Some sources could not be queried.</p>}
    </DashboardPanel>
  </div></AppShell>;
}
