import { useCallback, useEffect, useState } from 'react';
import { Activity, ClipboardList, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { ROUTES } from '../lib/routes';

const PREFIX = '/unidirectional/incidents';
const RULES = [
  ['SHARED_FLOW_ID', 'Exact shared flow identifier'],
  ['SHARED_IOC_ID', 'Exact shared IOC identifier'],
  ['EXPLICIT_EVIDENCE_REFERENCE', 'Explicit source-record reference'],
  ['SHARED_CAPTURE_IP_WITHIN_WINDOW', 'Shared IP, same capture and configured time window'],
  ['SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW', 'Shared domain, same capture and configured time window'],
  ['SHARED_CAPTURE_TLS_WITHIN_WINDOW', 'Shared TLS fingerprint, same capture and configured time window'],
];
const STATUSES = ['NEW', 'OPEN', 'INVESTIGATING', 'CONTAINMENT_RECOMMENDED', 'RESOLVED', 'CLOSED', 'REOPENED'];
const MODULES = ['FEATURE1', 'FEATURE2', 'FEATURE3', 'FEATURE4', 'FEATURE5', 'FEATURE6', 'FEATURE7', 'FEATURE8', 'FEATURE9', 'FEATURE10'];
const MODULE_PATHS = {
  FEATURE1: ROUTES.feature1,
  FEATURE2: ROUTES.feature2,
  FEATURE3: ROUTES.feature3,
  FEATURE4: ROUTES.feature4,
  FEATURE5: ROUTES.feature5,
  FEATURE6: ROUTES.feature6,
  FEATURE7: ROUTES.feature7,
  FEATURE8: ROUTES.feature8,
  FEATURE9: ROUTES.feature9,
  FEATURE10: ROUTES.feature10,
};
const box = 'rounded-xl border border-white/10 bg-[#091426]/80 p-4';
const input = 'rounded-lg border border-white/15 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-cyan/60';
const button = 'rounded-lg border border-cyan/30 bg-cyan/10 px-3 py-2 text-xs font-semibold text-cyan hover:bg-cyan/20 disabled:cursor-not-allowed disabled:opacity-40';
const value = (item) => item === null || item === undefined || item === '' ? 'Unavailable' : String(item);
const errorText = (error) => {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => `${(item.loc || []).filter((part) => part !== 'body').join('.') || 'request'}: ${item.msg}`).join(' · ');
  return typeof detail === 'string' ? detail : error?.message || 'Request failed.';
};

function Metric({ label, count }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase tracking-wide text-white/45">{label}</p>
    <p className="mt-1 text-xl font-semibold text-cyan">{value(count)}</p>
  </div>;
}

function Panel({ title, children, action }) {
  return <section className={`${box} space-y-3`}>
    <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-display text-lg text-cyan">{title}</h2>{action}</div>
    {children}
  </section>;
}

function shownTime(value) {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

export default function IncidentManagement() {
  const { user } = useAuth();
  const admin = String(user?.role || '').toLowerCase() === 'admin';
  const [dashboard, setDashboard] = useState(null);
  const [page, setPage] = useState({ items: [], total: 0 });
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [audit, setAudit] = useState({ items: [], total: 0 });
  const [policy, setPolicy] = useState(null);
  const [draft, setDraft] = useState({ correlation_window_seconds: '', max_records_per_run: '', max_capture_flows_per_run: '', correlation_rules: [] });
  const [draftReady, setDraftReady] = useState(false);
  const [analysts, setAnalysts] = useState([]);
  const [filters, setFilters] = useState({ q: '', status: '', severity: '', category: '', assigned_analyst_id: '', start_time: '', end_time: '' });
  const [offset, setOffset] = useState(0);
  const [runReason, setRunReason] = useState('');
  const [note, setNote] = useState('');
  const [statusReason, setStatusReason] = useState('');
  const [nextStatus, setNextStatus] = useState('');
  const [assignReason, setAssignReason] = useState('');
  const [assignee, setAssignee] = useState('');
  const [evidenceRef, setEvidenceRef] = useState({ source_module: 'FEATURE3', source_record_id: '', capture_id: '', reason: '' });
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const params = { limit: 50, offset,
        ...(filters.q.trim() ? { q: filters.q.trim() } : {}),
        ...(filters.status ? { status: filters.status } : {}),
        ...(filters.severity ? { severity: filters.severity } : {}),
        ...(filters.category ? { category: filters.category } : {}),
        ...(filters.assigned_analyst_id ? { assigned_analyst_id: Number(filters.assigned_analyst_id) } : {}),
        ...(filters.start_time ? { start_time: new Date(filters.start_time).toISOString() } : {}),
        ...(filters.end_time ? { end_time: new Date(filters.end_time).toISOString() } : {}),
      };
      const requests = [api.get(`${PREFIX}/dashboard`), api.get(PREFIX, { params })];
      requests.push(api.get(`${PREFIX}/correlation-policy`));
      if (admin) requests.push(api.get(`${PREFIX}/analysts`));
      const [dash, incidents, config, analystsResponse] = await Promise.all([
        ...requests,
        ...(admin ? [] : [Promise.resolve({ data: null }), Promise.resolve({ data: { items: [] } })]),
      ]);
      setDashboard(dash.data);
      setPage(incidents.data);
      setPolicy(config.data);
      if (admin) {
        setAnalysts(analystsResponse.data.items || []);
        if (!draftReady) {
          const saved = config.data.policy;
          if (saved) setDraft({
            correlation_window_seconds: String(saved.correlation_window_seconds),
            max_records_per_run: String(saved.max_records_per_run),
            max_capture_flows_per_run: String(saved.max_capture_flows_per_run),
            correlation_rules: saved.correlation_rules || [],
          });
          setDraftReady(true);
        }
      }
      setMessage('');
    } catch (error) { setMessage(errorText(error)); }
    finally { if (!quiet) setLoading(false); }
  }, [admin, draftReady, filters, offset]);

  const loadDetail = useCallback(async (incidentId = selectedId) => {
    if (!incidentId) { setDetail(null); return; }
    try {
      const [response, auditResponse] = await Promise.all([
        api.get(`${PREFIX}/${encodeURIComponent(incidentId)}`),
        ...(admin ? [api.get(`${PREFIX}/${encodeURIComponent(incidentId)}/audit`, { params: { limit: 100, offset: 0 } })] : []),
      ]);
      setDetail(response.data);
      if (admin) setAudit(auditResponse.data);
      setNextStatus(response.data.status);
      setAssignee(response.data.assigned_analyst?.id ? String(response.data.assigned_analyst.id) : '');
    } catch (error) { setMessage(errorText(error)); }
  }, [admin, selectedId]);

  useEffect(() => { load(false); }, [load]);
  useEffect(() => { if (selectedId) loadDetail(selectedId); }, [selectedId, loadDetail]);
  useEffect(() => {
    const socket = createAlertsSocket((event) => {
      if (event?.channel === 'incident_update') {
        void load(true);
        if (!event.payload?.incident_id || event.payload.incident_id === selectedId) void loadDetail(selectedId);
      }
    });
    return () => socket.safeClose();
  }, [load, loadDetail, selectedId]);

  async function savePolicy(event) {
    event.preventDefault();
    const windowSeconds = Number(draft.correlation_window_seconds);
    const maxRecords = Number(draft.max_records_per_run);
    const maxFlows = Number(draft.max_capture_flows_per_run);
    if (![windowSeconds, maxRecords, maxFlows].every(Number.isSafeInteger) || windowSeconds <= 0 || maxRecords <= 0 || maxFlows <= 0 || !draft.correlation_rules.length) {
      setMessage('Enter positive whole-number limits and select at least one correlation rule.'); return;
    }
    setBusy(true);
    try {
      const payload = { correlation_window_seconds: windowSeconds, max_records_per_run: maxRecords,
        max_capture_flows_per_run: maxFlows, correlation_rules: draft.correlation_rules };
      const response = await api.put(`${PREFIX}/correlation-policy`, payload);
      setPolicy({ state: 'CONFIGURED', ...response.data });
      setMessage('Administrator correlation policy saved. No incident scan started.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function runCorrelation(event) {
    event.preventDefault();
    if (!runReason.trim()) { setMessage('Enter a reason for the explicit correlation run.'); return; }
    setBusy(true);
    try {
      const response = await api.post(`${PREFIX}/correlation/run`, { reason: runReason.trim() });
      setMessage(`Correlation run ${response.data.run_id} completed: ${response.data.incidents_created} created, ${response.data.incidents_updated} updated${response.data.records_truncated ? '; record cap reached' : ''}.`);
      setRunReason('');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function changeStatus(event) {
    event.preventDefault();
    if (!detail || !statusReason.trim() || nextStatus === detail.status) return;
    setBusy(true);
    try {
      await api.patch(`${PREFIX}/${encodeURIComponent(detail.incident_id)}/status`, { status: nextStatus, reason: statusReason.trim() });
      setStatusReason(''); await load(true); await loadDetail(detail.incident_id);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function assignIncident(event) {
    event.preventDefault();
    if (!detail || !assignReason.trim()) return;
    setBusy(true);
    try {
      await api.patch(`${PREFIX}/${encodeURIComponent(detail.incident_id)}/assignment`, {
        analyst_id: assignee ? Number(assignee) : null, reason: assignReason.trim(),
      });
      setAssignReason(''); await load(true); await loadDetail(detail.incident_id);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function addNote(event) {
    event.preventDefault();
    if (!detail || !note.trim()) return;
    setBusy(true);
    try {
      await api.post(`${PREFIX}/${encodeURIComponent(detail.incident_id)}/notes`, { note: note.trim() });
      setNote(''); await load(true); await loadDetail(detail.incident_id);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function linkEvidence(event) {
    event.preventDefault();
    if (!detail || !evidenceRef.source_record_id.trim() || !evidenceRef.reason.trim()) return;
    setBusy(true);
    try {
      await api.post(`${PREFIX}/${encodeURIComponent(detail.incident_id)}/evidence`, {
        ...evidenceRef, source_record_id: evidenceRef.source_record_id.trim(),
        capture_id: evidenceRef.capture_id.trim() || null, reason: evidenceRef.reason.trim(),
      });
      setEvidenceRef((current) => ({ ...current, source_record_id: '', reason: '' }));
      await load(true); await loadDetail(detail.incident_id);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 text-white sm:px-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div><p className="text-xs uppercase tracking-[0.25em] text-cyan/70">Feature 11</p>
          <h1 className="mt-2 flex items-center gap-3 font-display text-3xl"><ClipboardList className="text-cyan" />Incident Management & Investigation</h1>
          <p className="mt-2 max-w-3xl text-sm text-white/55">Incidents group persisted detection evidence under an explicit correlation policy. They do not prove attacker identity or compromise and do not execute containment.</p>
        </div>
        <button className={button} disabled={loading} onClick={() => load(false)}><RefreshCw size={14} className="mr-1 inline" />Refresh</button>
      </header>
      {message && <div role="status" className="rounded-lg border border-amber-400/25 bg-amber-400/10 p-3 text-sm text-amber-100">{message}</div>}
      {loading && <p className="text-sm text-white/45">Loading database-backed incident records…</p>}

      <Panel title="Incident Dashboard">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Total incidents" count={dashboard?.total_incidents} />
          <Metric label="New" count={dashboard?.new_incidents} />
          <Metric label="Open" count={dashboard?.open_incidents} />
          <Metric label="Investigating" count={dashboard?.investigating_incidents} />
          <Metric label="Resolved" count={dashboard?.resolved_incidents} />
          <Metric label="Closed" count={dashboard?.closed_incidents} />
          <Metric label="Reopened" count={dashboard?.reopened_incidents} />
          <Metric label="Unassigned" count={dashboard?.unassigned_incidents} />
          <Metric label="Containment recommended" count={dashboard?.containment_recommended_incidents} />
        </div>
        {dashboard?.state === 'NO_INCIDENTS_AVAILABLE' && <p className="text-sm text-amber-200">NO_INCIDENTS_AVAILABLE · run explicit correlation after configuring policy and retaining real detection records.</p>}
        <div className="grid gap-3 md:grid-cols-2"><div><h3 className="text-xs text-white/50">Incidents by actual severity</h3><pre className="mt-1 overflow-auto text-xs text-white/70">{JSON.stringify(dashboard?.incidents_by_severity || {}, null, 2)}</pre></div>
          <div><h3 className="text-xs text-white/50">Incidents by actual category</h3><pre className="mt-1 overflow-auto text-xs text-white/70">{JSON.stringify(dashboard?.incidents_by_category || {}, null, 2)}</pre></div></div>
        {!!dashboard?.recently_updated?.length && <div><h3 className="text-xs text-white/50">Recently updated incidents</h3><div className="mt-2 grid gap-2 sm:grid-cols-2">{dashboard.recently_updated.map((item) => <button key={item.incident_id} className="rounded border border-white/10 p-2 text-left text-xs hover:bg-white/5" onClick={() => setSelectedId(item.incident_id)}><span className="block font-semibold">{item.title}</span><span className="mt-1 block text-white/45">{item.status} · {item.severity} · {shownTime(item.updated_at)}</span></button>)}</div></div>}
      </Panel>

      <Panel title="Incident Search and Filters" action={<span className="text-xs text-white/45">{page.total || 0} retained cases · offset {offset}</span>}>
        <form className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(event) => { event.preventDefault(); setOffset(0); }}>
          <label className="space-y-1 text-xs text-white/50">Search<input className={`${input} block w-full`} maxLength={255} value={filters.q} onChange={(event) => setFilters({ ...filters, q: event.target.value })} placeholder="Incident ID, title, category" /></label>
          <label className="space-y-1 text-xs text-white/50">Status<select className={`${input} block w-full`} value={filters.status} onChange={(event) => setFilters({ ...filters, status: event.target.value })}><option value="">All statuses</option>{STATUSES.map((status) => <option key={status}>{status}</option>)}</select></label>
          <label className="space-y-1 text-xs text-white/50">Severity<select className={`${input} block w-full`} value={filters.severity} onChange={(event) => setFilters({ ...filters, severity: event.target.value })}><option value="">All severities</option>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNAVAILABLE'].map((severity) => <option key={severity}>{severity}</option>)}</select></label>
          <label className="space-y-1 text-xs text-white/50">Category<input className={`${input} block w-full`} maxLength={128} value={filters.category} onChange={(event) => setFilters({ ...filters, category: event.target.value })} /></label>
          <label className="space-y-1 text-xs text-white/50">From (local time)<input className={`${input} block w-full`} type="datetime-local" value={filters.start_time} onChange={(event) => setFilters({ ...filters, start_time: event.target.value })} /></label>
          <label className="space-y-1 text-xs text-white/50">Through (local time)<input className={`${input} block w-full`} type="datetime-local" value={filters.end_time} onChange={(event) => setFilters({ ...filters, end_time: event.target.value })} /></label>
          {admin && <label className="space-y-1 text-xs text-white/50">Assigned analyst<select className={`${input} block w-full`} value={filters.assigned_analyst_id} onChange={(event) => setFilters({ ...filters, assigned_analyst_id: event.target.value })}><option value="">All analysts</option>{analysts.map((analyst) => <option key={analyst.id} value={analyst.id}>{analyst.email}</option>)}</select></label>}
          <button className={`${button} self-end`}><Search size={14} className="mr-1 inline" />Apply filters</button>
        </form>
        <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-xs"><thead className="text-white/45"><tr><th className="p-2">Incident</th><th className="p-2">Status</th><th className="p-2">Severity</th><th className="p-2">Category</th><th className="p-2">Observed</th><th className="p-2">Assigned</th></tr></thead><tbody>
          {(page.items || []).map((incident) => <tr key={incident.incident_id} onClick={() => setSelectedId(incident.incident_id)} className={`cursor-pointer border-t border-white/5 hover:bg-white/5 ${selectedId === incident.incident_id ? 'bg-cyan/10' : ''}`}>
            <td className="p-2"><span className="font-semibold">{incident.title}</span><span className="mt-1 block break-all font-mono text-[10px] text-white/35">{incident.incident_id}</span></td>
            <td className="p-2">{incident.status}</td><td className="p-2">{incident.severity}</td><td className="p-2">{incident.category}</td>
            <td className="p-2">{shownTime(incident.first_observed_at)} → {shownTime(incident.last_observed_at)}</td><td className="p-2">{incident.assigned_analyst?.email || 'Unassigned'}</td>
          </tr>)}
          {!page.items?.length && <tr><td className="p-4 text-center text-white/40" colSpan="6">NO_INCIDENTS_AVAILABLE</td></tr>}
        </tbody></table></div>
        <div className="flex justify-end gap-2"><button className={button} disabled={offset <= 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</button><button className={button} disabled={offset + 50 >= (page.total || 0)} onClick={() => setOffset(offset + 50)}>Next</button></div>
      </Panel>

      {detail && <Panel title={`Investigation · ${detail.incident_id}`}>
        {detail.merged_into_incident_id && <p className="text-xs text-amber-200">This historical case is retained and correlated into {detail.merged_into_incident_id}.</p>}
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4"><Metric label="Status" count={detail.status} /><Metric label="Incident severity" count={detail.severity} /><Metric label="First observed" count={shownTime(detail.first_observed_at)} /><Metric label="Last observed" count={shownTime(detail.last_observed_at)} /></div>
        <p className="text-sm text-white/65">Categories: {(detail.categories || []).join(', ') || 'Unavailable'} · Assigned: {detail.assigned_analyst?.email || 'Unassigned'} · Incident confidence: unavailable. Source confidence remains on its evidence record.</p>
        <p className="text-xs text-white/50">Correlation explanation: {JSON.stringify(detail.correlation_explanation)}</p>
        <div className="grid gap-3 lg:grid-cols-2"><div><h3 className="font-semibold text-cyan">Evidence timeline</h3>
          <div className="mt-2 max-h-[28rem] space-y-2 overflow-auto">{(detail.evidence || []).map((item) => <details key={item.evidence_id} className="rounded border border-white/10 p-3"><summary className="cursor-pointer text-xs">{item.source_module} · {item.evidence_type} · {item.source_record_id} · {shownTime(item.observed_at)}</summary>
            {MODULE_PATHS[item.source_module] ? <Link className="mt-2 inline-block text-xs text-cyan underline" to={MODULE_PATHS[item.source_module]}>Open {item.source_module} source module</Link> : <p className="mt-2 text-xs text-amber-200">EVIDENCE_UNAVAILABLE · source module page is unavailable.</p>}
            <p className="mt-2 break-all text-[10px] text-white/40">Capture {value(item.capture_id)} · Flows {item.flow_ids?.join(', ') || value(item.flow_id)} · IOCs {item.ioc_ids?.join(', ') || value(item.ioc_id)} · source severity {value(item.original_severity)} · source confidence {value(item.confidence_score)}</p>
            <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all text-[10px] text-white/60">{JSON.stringify(item.source_payload, null, 2)}</pre>
          </details>)}{!detail.evidence?.length && <p className="text-xs text-amber-200">EVIDENCE_UNAVAILABLE</p>}</div></div>
          <div><h3 className="font-semibold text-cyan">Investigation notes</h3><form className="mt-2 flex gap-2" onSubmit={addNote}><textarea className={`${input} min-h-20 flex-1`} maxLength={10000} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Add an append-only analyst note" /><button className={button} disabled={busy || !note.trim()}>Add note</button></form>
            <div className="mt-2 space-y-2">{(detail.notes || []).map((item) => <article key={item.note_id} className="rounded border border-white/10 p-2"><p className="whitespace-pre-wrap text-xs">{item.note}</p><p className="mt-1 text-[10px] text-white/40">{item.user || 'Former user'} · {shownTime(item.created_at)}</p></article>)}</div>
          </div></div>
        <div className="grid gap-3 lg:grid-cols-2"><div><h3 className="font-semibold text-cyan">Status history</h3><div className="mt-2 max-h-48 space-y-2 overflow-auto">{(detail.status_history || []).map((item) => <article key={item.audit_id} className="rounded border border-white/10 p-2 text-xs"><p>{item.action} · {item.user || 'Former user'} · {shownTime(item.created_at)}</p><p className="text-white/45">{item.reason || ''}</p></article>)}{!detail.status_history?.length && <p className="text-xs text-white/40">No status history recorded.</p>}</div></div>
          <div><h3 className="font-semibold text-cyan">Assignment history</h3><div className="mt-2 max-h-48 space-y-2 overflow-auto">{(detail.assignment_history || []).map((item) => <article key={item.audit_id} className="rounded border border-white/10 p-2 text-xs"><p>{item.user || 'Former user'} · {shownTime(item.created_at)}</p><p className="text-white/45">{item.assignment?.previous_analyst || 'Unassigned'} → {item.assignment?.new_analyst || 'Unassigned'} · {item.reason || ''}</p></article>)}{!detail.assignment_history?.length && <p className="text-xs text-white/40">No assignment history recorded.</p>}</div></div></div>
        <form className="grid gap-2 sm:grid-cols-[1fr_2fr_auto]" onSubmit={changeStatus}><label className="text-xs text-white/50">Change status<select className={`${input} mt-1 block w-full`} value={nextStatus} onChange={(event) => setNextStatus(event.target.value)}>{STATUSES.map((status) => <option key={status}>{status}</option>)}</select></label><label className="text-xs text-white/50">Reason<input className={`${input} mt-1 block w-full`} maxLength={2000} required value={statusReason} onChange={(event) => setStatusReason(event.target.value)} /></label><button className={`${button} self-end`} disabled={busy || nextStatus === detail.status}>Update status</button></form>
        {admin && <div className="grid gap-4 lg:grid-cols-2"><form className="grid gap-2 sm:grid-cols-[1fr_2fr_auto]" onSubmit={assignIncident}><label className="text-xs text-white/50">Assign analyst<select className={`${input} mt-1 block w-full`} value={assignee} onChange={(event) => setAssignee(event.target.value)}><option value="">Unassigned</option>{analysts.map((analyst) => <option key={analyst.id} value={analyst.id}>{analyst.email}</option>)}</select></label><label className="text-xs text-white/50">Assignment reason<input className={`${input} mt-1 block w-full`} required value={assignReason} onChange={(event) => setAssignReason(event.target.value)} /></label><button className={`${button} self-end`} disabled={busy}>Assign</button></form>
          <div><h3 className="text-sm font-semibold text-cyan">Administrator audit history</h3><div className="mt-2 max-h-56 space-y-2 overflow-auto">{audit.items?.map((item) => <div key={item.audit_id} className="rounded border border-white/10 p-2 text-[10px]"><p>{item.action} · {item.user || 'Former user'} · {shownTime(item.created_at)}</p><p className="mt-1 text-white/45">{item.reason || ''}</p></div>)}</div></div></div>}
        <form className="grid gap-2 md:grid-cols-4" onSubmit={linkEvidence}><label className="text-xs text-white/50">Original module<select className={`${input} mt-1 block w-full`} value={evidenceRef.source_module} onChange={(event) => setEvidenceRef({ ...evidenceRef, source_module: event.target.value })}>{MODULES.map((module) => <option key={module}>{module}</option>)}</select></label><label className="text-xs text-white/50">Source record ID<input className={`${input} mt-1 block w-full`} required maxLength={255} value={evidenceRef.source_record_id} onChange={(event) => setEvidenceRef({ ...evidenceRef, source_record_id: event.target.value })} /></label><label className="text-xs text-white/50">Capture ID {['FEATURE1', 'FEATURE2'].includes(evidenceRef.source_module) ? '(required)' : '(if needed)'}<input className={`${input} mt-1 block w-full`} required={['FEATURE1', 'FEATURE2'].includes(evidenceRef.source_module)} maxLength={64} value={evidenceRef.capture_id} onChange={(event) => setEvidenceRef({ ...evidenceRef, capture_id: event.target.value })} /></label><label className="text-xs text-white/50">Reason<input className={`${input} mt-1 block w-full`} required minLength={3} value={evidenceRef.reason} onChange={(event) => setEvidenceRef({ ...evidenceRef, reason: event.target.value })} /></label><button className={`${button} md:col-span-4`} disabled={busy}>Link verified original evidence</button></form>
        <details><summary className="cursor-pointer text-xs text-cyan">Related evidence by type</summary><pre className="mt-2 max-h-64 overflow-auto text-[10px] text-white/50">{JSON.stringify({ alerts: detail.related_alerts?.length, flows: detail.related_flows?.length, captures: detail.related_captures?.length, ioc_matches: detail.related_iocs?.length }, null, 2)}</pre></details>
        <p className="text-[10px] text-white/40">CONTAINMENT_RECOMMENDED is a case label only. This module does not execute response, mitigation, scanning, or network actions. Source snapshots are append-only and retain their provenance.</p>
      </Panel>}

      {!admin && <Panel title="Read-only Correlation Policy">
        <p className="text-xs text-white/50">{policy?.configuration_reason || policy?.state || 'UNAVAILABLE'} · saved version {value(policy?.policy_version)} · updated {shownTime(policy?.policy_updated_at)}</p>
        {policy?.errors?.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-amber-100/70">{policy.errors.map((error) => <li key={error}>{error}</li>)}</ul>}
        {policy?.policy && <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/55">{JSON.stringify(policy.policy, null, 2)}</pre>}
      </Panel>}

      {admin && <Panel title="Administrator Correlation Policy">
        <p className="text-xs text-white/50">No policy is assumed until you save one. Capture ID or temporal proximity alone never creates a relationship. Capture-based IP/domain/TLS rules require the same capture and timestamps inside the configured window.</p>
        <p className="text-xs text-white/45">Saved policy: {policy?.state || 'UNCONFIGURED'} · version {value(policy?.policy_version)} · {policy?.errors?.join('; ')}</p>
        <form onSubmit={savePolicy} className="grid gap-3 sm:grid-cols-3">
          <label className="space-y-1 text-xs text-white/60">Correlation window (seconds)<input className={`${input} block w-full`} type="number" min="1" max="604800" step="1" required value={draft.correlation_window_seconds} onChange={(event) => setDraft({ ...draft, correlation_window_seconds: event.target.value })} /></label>
          <label className="space-y-1 text-xs text-white/60">Maximum detection records per run<input className={`${input} block w-full`} type="number" min="1" max="50000" step="1" required value={draft.max_records_per_run} onChange={(event) => setDraft({ ...draft, max_records_per_run: event.target.value })} /></label>
          <label className="space-y-1 text-xs text-white/60">Maximum referenced flow records<input className={`${input} block w-full`} type="number" min="1" max="100000" step="1" required value={draft.max_capture_flows_per_run} onChange={(event) => setDraft({ ...draft, max_capture_flows_per_run: event.target.value })} /></label>
          <fieldset className="space-y-2 sm:col-span-3"><legend className="text-xs text-white/60">Enabled evidence rules (administrator selected)</legend><div className="grid gap-2 sm:grid-cols-2">{RULES.map(([rule, label]) => <label key={rule} className="flex items-start gap-2 text-xs text-white/65"><input type="checkbox" checked={draft.correlation_rules.includes(rule)} onChange={(event) => setDraft((current) => ({ ...current, correlation_rules: event.target.checked ? [...current.correlation_rules, rule] : current.correlation_rules.filter((item) => item !== rule) }))} /><span>{label}</span></label>)}</div></fieldset>
          <button className={`${button} sm:col-span-3`} disabled={busy}><ShieldCheck size={14} className="mr-1 inline" />Save policy</button>
        </form>
        <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={runCorrelation}><label className="text-xs text-white/60">Explicit correlation run reason<input className={`${input} mt-1 block w-full`} required minLength={3} maxLength={500} value={runReason} onChange={(event) => setRunReason(event.target.value)} placeholder="Why is this evidence review being run?" /></label><button className={`${button} self-end`} disabled={busy || policy?.state !== 'CONFIGURED'}><Activity size={14} className="mr-1 inline" />Run correlation</button></form>
        {policy?.state !== 'CONFIGURED' && <p className="text-xs text-amber-200">Save a valid policy before starting explicit correlation.</p>}
      </Panel>}
    </main>
  </AppShell>;
}
