import { useCallback, useEffect, useState } from 'react';
import AppShell from '../components/AppShell';
import { DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';

const input = 'rounded-lg border border-white/15 bg-black/25 px-3 py-2 text-sm text-white';

export default function AdminAuditLogs() {
  const [data, setData] = useState({ items: [], total: null });
  const [filters, setFilters] = useState({ q: '', role: '', status_code: '' });
  const [applied, setApplied] = useState({ q: '', role: '', status_code: '' });
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try { const { data: result } = await api.get('/admin/audit-logs', { params: { limit: 50, offset, ...(applied.q ? { q: applied.q } : {}), ...(applied.role ? { role: applied.role } : {}), ...(applied.status_code ? { status_code: Number(applied.status_code) } : {}) } }); setData(result); setError(''); }
    catch (requestError) { setError(requestError?.response?.data?.detail || requestError?.message || 'Audit log history is unavailable.'); }
    finally { setLoading(false); }
  }, [offset, applied]);
  useEffect(() => { void load(); }, [load]);

  function submit(event) { event.preventDefault(); setOffset(0); setApplied({ ...filters, q: filters.q.trim() }); }

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">Administrator workspace · existing audit_logs table</p><h1 className="mt-2 font-display text-3xl text-amber-100">Audit Logs</h1><p className="mt-2 text-sm text-white/60">Searchable request records written by the existing security middleware.</p></header>
    {error && <p role="alert" className="rounded-lg border border-rose-300/20 p-3 text-sm text-rose-100">{error}</p>}
    <DashboardPanel title="Search Audit History"><form onSubmit={submit} className="grid gap-2 md:grid-cols-4"><input aria-label="Search audit logs" className={input} placeholder="Path, action, IP or detail" value={filters.q} onChange={(event) => setFilters({ ...filters, q: event.target.value })}/><select aria-label="Role filter" className={input} value={filters.role} onChange={(event) => setFilters({ ...filters, role: event.target.value })}><option value="">All roles</option><option value="admin">admin</option><option value="analyst">analyst</option><option value="anonymous">anonymous</option></select><input aria-label="HTTP status filter" className={input} type="number" min="100" max="599" placeholder="HTTP status" value={filters.status_code} onChange={(event) => setFilters({ ...filters, status_code: event.target.value })}/><button className="rounded-lg border border-amber-200/30 px-3 py-2 text-sm text-amber-100">Apply filters</button></form></DashboardPanel>
    <DashboardPanel title="Recorded Actions" subtitle={loading ? 'Loading audit data…' : `${data.total ?? 'UNAVAILABLE'} matching records`}>
      {data.items.length ? <div className="space-y-2">{data.items.map((item) => <details key={item.id} className="rounded-xl border border-white/10 bg-black/20 p-3"><summary className="cursor-pointer"><span className="text-sm font-semibold text-white">{item.action}</span><span className="ml-2 text-xs text-amber-100/70">HTTP {item.status_code}</span><span className="ml-2 text-xs text-white/45">{item.created_at ? new Date(item.created_at).toLocaleString() : 'Time unavailable'} · {item.role} · user {item.user_id ?? 'anonymous'}</span></summary><dl className="mt-3 grid gap-2 text-xs text-white/65 sm:grid-cols-2"><div><dt className="text-white/40">Path</dt><dd>{item.request_path}</dd></div><div><dt className="text-white/40">Method</dt><dd>{item.request_method}</dd></div><div><dt className="text-white/40">Affected resource</dt><dd>{item.request_path}</dd></div><div><dt className="text-white/40">Client address</dt><dd>{item.ip_address}</dd></div><div className="sm:col-span-2"><dt className="text-white/40">Recorded request metadata</dt><dd><pre className="mt-1 overflow-auto">{JSON.stringify(item.event_metadata, null, 2)}</pre></dd></div><div className="sm:col-span-2"><dt className="text-white/40">Result detail</dt><dd>{item.detail}</dd></div></dl></details>)}</div> : <p className="text-sm text-white/50">{loading ? 'Loading…' : data.total === 0 ? 'No audit records match these filters.' : 'Audit records are unavailable.'}</p>}
      <div className="mt-3 flex items-center justify-between text-xs text-white/50"><span>Offset {offset}</span><div className="flex gap-2"><button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))} className="rounded border border-white/15 px-3 py-1 disabled:opacity-35">Previous</button><button disabled={data.total == null || offset + 50 >= data.total} onClick={() => setOffset(offset + 50)} className="rounded border border-white/15 px-3 py-1 disabled:opacity-35">Next</button></div></div>
    </DashboardPanel>
  </div></AppShell>;
}
