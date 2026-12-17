import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardMetric, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { createAlertsSocket } from '../lib/socket';
import { formatBytes, formatCount, valueOrUnavailable } from '../lib/roleDashboard';

const rowField = (flow, keys) => keys.map((key) => flow?.[key]).find((value) => value !== null && value !== undefined && value !== '') ?? null;

export default function AnalystLiveMonitoring() {
  const [live, setLive] = useState(null);
  const [traffic, setTraffic] = useState(null);
  const [captures, setCaptures] = useState([]);
  const [flows, setFlows] = useState([]);
  const [selectedCapture, setSelectedCapture] = useState('');
  const [featureData, setFeatureData] = useState(null);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    const [liveResult, overviewResult, captureResult, flowResult] = await Promise.allSettled([
      api.get('/unidirectional/live/status'), api.get('/unidirectional/overview'),
      api.get('/unidirectional/captures', { params: { limit: 30 } }), api.get('/unidirectional/flows'),
    ]);
    if (liveResult.status === 'fulfilled') setLive(liveResult.value.data);
    if (overviewResult.status === 'fulfilled') setTraffic(overviewResult.value.data);
    if (captureResult.status === 'fulfilled') {
      const items = captureResult.value.data.items || [];
      setCaptures(items);
      setSelectedCapture((current) => current && items.some((item) => item.capture_id === current) ? current : items.find((item) => item.status === 'COMPLETED')?.capture_id || '');
    }
    if (flowResult.status === 'fulfilled') setFlows(flowResult.value.data.items || []);
    setError([liveResult, overviewResult, captureResult, flowResult].every((item) => item.status === 'rejected') ? 'Live monitoring APIs are unavailable.' : '');
    setLoading(false);
  }, []);

  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 5000); const socket = createAlertsSocket((event) => { if (['unidirectional_alert', 'threat_alert', 'incident_update', 'monitoring_status'].includes(event?.channel)) void load(); }); return () => { window.clearInterval(timer); socket.safeClose(); }; }, [load]);

  useEffect(() => {
    let active = true;
    if (!selectedCapture) { setFeatureData(null); return () => { active = false; }; }
    api.get(`/unidirectional/captures/${encodeURIComponent(selectedCapture)}/features`, { params: { page: 1, page_size: 20 } })
      .then(({ data }) => { if (active) setFeatureData(data); })
      .catch((requestError) => { if (active) { setFeatureData(null); setError(requestError?.response?.data?.detail || 'Selected capture metadata is unavailable.'); } });
    return () => { active = false; };
  }, [selectedCapture]);

  const liveMetrics = live?.metrics || {};
  const candidates = [...(live?.flows || []), ...flows];
  const uniqueFlows = [...new Map(candidates.map((flow, index) => [flow.flow_id || `${flow.source_ip}-${flow.destination_ip}-${flow.source_port}-${index}`, flow])).values()];
  const filteredFlows = useMemo(() => {
    const query = search.trim().toLowerCase();
    return query ? uniqueFlows.filter((flow) => JSON.stringify(flow).toLowerCase().includes(query)) : uniqueFlows;
  }, [search, live, flows]);
  const completedCaptures = captures.filter((capture) => capture.status === 'COMPLETED');

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-cyan-300/20 bg-cyan-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-cyan-100/65">Analyst workspace · read only</p><h1 className="mt-2 font-display text-3xl text-cyan-100">Live Monitoring</h1><p className="mt-2 text-sm text-white/60">Current passive sensor state, packet metadata, Feature 2 flow records, and completed capture metadata. Capture approval and controls are administrator-only.</p><div className="mt-4"><DashboardLink to="/analyst/network-analysis">Open full Feature 2 analysis</DashboardLink></div></header>
    {loading && <p role="status" className="text-sm text-white/50">Loading monitoring data…</p>}{error && <p role="alert" className="rounded-lg border border-amber-300/20 p-3 text-sm text-amber-100">{error}</p>}
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4"><DashboardMetric label="Capture state" value={live?.ui_state || live?.status || 'UNAVAILABLE'} detail={live?.error || live?.interface_name || live?.provider?.reason || 'No current session details'} /><DashboardMetric label="Packets received" value={formatCount(liveMetrics.packets_received)} detail={`Last packet ${live?.last_received_packet_timestamp || 'UNAVAILABLE'}`} /><DashboardMetric label="Bytes received" value={formatBytes(liveMetrics.bytes_received)} detail={`Drops ${formatCount(liveMetrics.dropped_packets)} · queue ${formatCount(liveMetrics.queue_depth)}`} /><DashboardMetric label="Active flows" value={formatCount(liveMetrics.active_flows)} detail="From the current live session snapshot" /></div>
    <DashboardPanel title="Feature 2 Flow Records" subtitle="Only packet/flow metadata is shown; payload data is not requested or rendered.">
      <div className="mb-3 flex flex-wrap gap-2"><input aria-label="Filter flows" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter address, port, protocol, or flow ID" className="min-w-64 flex-1 rounded-lg border border-white/15 bg-black/25 px-3 py-2 text-sm text-white" /><button type="button" onClick={() => void load()} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-xs text-white/70"><RefreshCw size={14}/> Refresh</button></div>
      {filteredFlows.length ? <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-xs"><thead className="text-white/45"><tr>{['Flow ID','Source','Destination','Protocol','Packets','Bytes','Capture time','Direction'].map((heading) => <th key={heading} className="p-2">{heading}</th>)}</tr></thead><tbody>{filteredFlows.slice(0, 50).map((flow, index) => <tr key={flow.flow_id || index} className="border-t border-white/10 text-white/75"><td className="max-w-48 truncate p-2 font-mono" title={flow.flow_id}>{flow.flow_id || 'UNAVAILABLE'}</td><td className="p-2">{rowField(flow, ['source_ip','src_ip']) || 'UNAVAILABLE'}:{rowField(flow,['source_port','src_port']) ?? '—'}</td><td className="p-2">{rowField(flow, ['destination_ip','dst_ip']) || 'UNAVAILABLE'}:{rowField(flow,['destination_port','dst_port']) ?? '—'}</td><td className="p-2">{rowField(flow,['protocol','transport_protocol']) || 'UNAVAILABLE'}</td><td className="p-2">{formatCount(rowField(flow,['packet_count','packets']))}</td><td className="p-2">{formatBytes(rowField(flow,['byte_count','bytes']))}</td><td className="p-2">{rowField(flow,['last_seen','timestamp','capture_timestamp']) || 'UNAVAILABLE'}</td><td className="p-2">{rowField(flow,['direction']) || 'UNKNOWN'}</td></tr>)}</tbody></table></div> : <p className="text-sm text-white/50">{loading ? 'Loading flow records…' : traffic?.source_status?.state === 'WAITING_FOR_SOURCE' || traffic?.source_status?.state === 'UNAVAILABLE' ? 'WAITING_FOR_TRAFFIC' : 'No flow metadata is currently available.'}</p>}
    </DashboardPanel>
    <DashboardPanel title="Capture History and Feature Records" subtitle="Capture selection is limited to successfully completed ingestion jobs.">
      <label className="block text-xs text-white/50">Completed capture<select aria-label="Completed capture" value={selectedCapture} onChange={(event) => setSelectedCapture(event.target.value)} className="mt-2 w-full rounded-lg border border-white/15 bg-[#071522] p-2 text-sm text-white"><option value="">Select completed capture</option>{completedCaptures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id}</option>)}</select></label>
      {completedCaptures.length === 0 && <p className="mt-3 text-sm text-white/50">No completed captures are available.</p>}
      {featureData && <div className="mt-3 space-y-2">{(featureData.items || []).slice(0, 10).map((item, index) => <details key={item.feature_record_id || item.window_id || index} className="rounded-lg border border-white/10 bg-black/20 p-3"><summary className="cursor-pointer text-sm text-cyan-100">{item.window_start || item.timestamp || `Feature record ${index + 1}`} · {item.flow_count ?? item.feature_groups?.length ?? 'metadata'}</summary><pre className="mt-3 overflow-auto text-xs text-white/60">{JSON.stringify(item, null, 2)}</pre></details>)}</div>}
    </DashboardPanel>
  </div></AppShell>;
}
