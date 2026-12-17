import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardMetric, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { formatBytes, formatCount, valueOrUnavailable } from '../lib/roleDashboard';

export default function AdminNetworkManagement() {
  const [snapshot, setSnapshot] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    const [live, interfaces, health, sessions] = await Promise.allSettled([
      api.get('/unidirectional/live/status'), api.get('/unidirectional/live/interfaces'),
      api.get('/unidirectional/captures/health'), api.get('/unidirectional/live/sessions', { params: { limit: 10 } }),
    ]);
    setSnapshot({ live: live.status === 'fulfilled' ? live.value.data : null, interfaces: interfaces.status === 'fulfilled' ? interfaces.value.data : null, health: health.status === 'fulfilled' ? health.value.data : null, sessions: sessions.status === 'fulfilled' ? sessions.value.data : null });
    setError([live, interfaces, health, sessions].every((item) => item.status === 'rejected') ? 'Capture management APIs are unavailable.' : '');
    setLoading(false);
  }, []);

  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 10000); return () => window.clearInterval(timer); }, [load]);
  const metrics = snapshot?.live?.metrics || {};

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">Administrator workspace · Feature 1 and Feature 2</p><h1 className="mt-2 font-display text-3xl text-amber-100">Capture & Network Management</h1><p className="mt-2 text-sm text-white/60">Inspect provider and interface state here. Approval, start, stop, and CIDR changes remain explicit actions in the existing validated control pages.</p></header>
    <div className="flex flex-wrap gap-2"><DashboardLink to="/unidirectional-defense">Open approved capture controls</DashboardLink><DashboardLink to="/unidirectional-defense/network-features">Configure protected CIDRs and inspect Feature 2</DashboardLink><DashboardLink to="/unidirectional-defense/traffic-ingestion">Upload and review offline captures</DashboardLink></div>
    {loading && <p role="status" className="text-sm text-white/50">Loading capture status…</p>}{error && <p role="alert" className="text-sm text-amber-100">{error}</p>}
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4"><DashboardMetric label="Capture status" value={snapshot?.live?.ui_state || snapshot?.live?.status || 'UNAVAILABLE'} detail={snapshot?.live?.error || snapshot?.live?.interface_name || 'Current single live capture session'} tone="amber"/><DashboardMetric label="Provider" value={snapshot?.live?.provider?.provider_name || snapshot?.live?.provider?.name || snapshot?.live?.provider?.status || 'UNAVAILABLE'} detail={snapshot?.live?.provider?.reason || snapshot?.live?.provider?.version || 'Provider detail unavailable'}/><DashboardMetric label="Packets received" value={formatCount(metrics.packets_received)} detail={`Processed: ${formatCount(metrics.packets_processed)}`}/><DashboardMetric label="Bytes received" value={formatBytes(metrics.bytes_received)} detail={`Drops: ${formatCount(metrics.dropped_packets)} · Queue: ${formatCount(metrics.queue_depth)}`}/></div>
    <div className="grid gap-4 xl:grid-cols-2">
      <DashboardPanel title="Interface Approval State" subtitle="Backend discovered records and the explicitly approved list.">{snapshot?.interfaces ? <><p className="text-xs text-white/50">Can manage: {snapshot.interfaces.can_manage === true ? 'YES' : 'NO'} · Approval database: {valueOrUnavailable(snapshot.interfaces.approval_database_available)}</p><p className="mt-2 text-xs text-white/50">Approved identifiers</p>{snapshot.interfaces.approved_interfaces?.length ? <ul className="mt-2 space-y-1 text-sm text-amber-100">{snapshot.interfaces.approved_interfaces.map((item) => <li key={typeof item === 'string' ? item : item.identifier}>{typeof item === 'string' ? item : item.name || item.identifier}</li>)}</ul> : <p className="mt-2 text-sm text-white/50">No approved interfaces are currently reported.</p>}<p className="mt-3 text-xs text-white/40">{snapshot.interfaces.configuration_reason || snapshot.interfaces.capture_notice || ''}</p></> : <p className="text-sm text-white/50">Interface discovery unavailable.</p>}</DashboardPanel>
      <DashboardPanel title="Recent Live Sessions" subtitle="Persisted Feature 1 session history.">{snapshot?.sessions?.items?.length ? <div className="space-y-2">{snapshot.sessions.items.map((session) => <div key={session.capture_session_id} className="rounded-lg border border-white/10 bg-black/20 p-3"><div className="flex justify-between gap-2 text-sm"><span className="text-white">{session.interface_name || session.interface_id || session.capture_session_id}</span><span className="text-amber-100">{session.status}</span></div><p className="mt-1 text-xs text-white/45">{session.started_at || 'Start time unavailable'} · {formatCount(session.packets_received)} packets · {formatBytes(session.bytes_received)}</p>{session.last_error && <p className="mt-1 text-xs text-rose-200">{session.last_error}</p>}</div>)}</div> : snapshot?.sessions ? <p className="text-sm text-white/50">No live sessions have been recorded.</p> : <p className="text-sm text-white/50">Session history unavailable.</p>}</DashboardPanel>
    </div>
  </div></AppShell>;
}
