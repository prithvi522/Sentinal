import { useCallback, useEffect, useRef, useState } from 'react';
import { FileUp, Pause, Play, RotateCcw, ShieldCheck, Square } from 'lucide-react';
import AppShell from '../components/AppShell';
import KpiCard from '../components/KpiCard';
import { api } from '../lib/api';
import { createTicketedWebSocket } from '../lib/socket';

const scenarios = [
  ['normal', 'Normal'], ['syn_flood', 'SYN Flood'], ['udp_amplification', 'UDP Amplification'],
  ['c2', 'C2 Beacon'], ['dga', 'DGA'], ['dns_tunnel', 'DNS Tunnel'],
  ['port_scan', 'Port Scan'], ['exfiltration', 'Exfiltration'],
];
const tone = {
  CRITICAL: 'text-danger border-danger/40 bg-danger/10',
  HIGH: 'text-warning border-warning/40 bg-warning/10',
  MEDIUM: 'text-warning border-warning/40 bg-warning/10',
  LOW: 'text-lime border-lime/40 bg-lime/10',
};
const activeCaptureStates = ['STARTING', 'WAITING_FOR_TRAFFIC', 'RECEIVING', 'LIVE', 'DEGRADED'];

export default function UnidirectionalTraffic() {
  const [data, setData] = useState(null);
  const [scenario, setScenario] = useState('normal');
  const [speed, setSpeed] = useState(1);
  const [pcapReplaySpeed, setPcapReplaySpeed] = useState(10);
  const [pcapReplayFile, setPcapReplayFile] = useState(null);
  const [pcapReplay, setPcapReplay] = useState(null);
  const [pcapReplayPackets, setPcapReplayPackets] = useState([]);
  const [pcapReplayFlows, setPcapReplayFlows] = useState([]);
  const [detectorAlerts, setDetectorAlerts] = useState([]);
  const pcapReplayInput = useRef(null);
  const [error, setError] = useState('');
  const [interfaces, setInterfaces] = useState([]);
  const [interfaceDetails, setInterfaceDetails] = useState([]);
  const [canManageLiveCapture, setCanManageLiveCapture] = useState(false);
  const [liveInterface, setLiveInterface] = useState('');
  const [liveStatus, setLiveStatus] = useState(null);
  const [captureProvider, setCaptureProvider] = useState(null);
  const [captureConfigurationReason, setCaptureConfigurationReason] = useState('');
  const [liveSessions, setLiveSessions] = useState([]);
  const [featureRecords, setFeatureRecords] = useState([]);
  const [operationsStatus, setOperationsStatus] = useState(null);
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [preflightResult, setPreflightResult] = useState(null);
  const [approvalBusy, setApprovalBusy] = useState('');

  const load = useCallback(async () => {
    try {
      const { data: overview } = await api.get('/unidirectional/overview');
      setData(overview);
      setError('');
    } catch {
      setError('Passive traffic service is unavailable.');
    }
  }, []);

  const controlDemo = async (operation, payload) => {
    try {
      const { data: overview } = await api.post(`/unidirectional/demo/${operation}`, payload);
      setData(overview);
      setError('');
    } catch (err) {
      setError(err?.response?.data?.detail || 'Unable to update the offline demo.');
    }
  };

  const uploadPcap = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append('file', file);
    try {
      const { data: result } = await api.post('/unidirectional/analyze-pcap', form);
      setError(`${result.packets_processed ?? 0} packets replayed; ${result.flows_analyzed ?? 0} flow records processed; ${result.alerts_generated ?? 0} aggregated detection incidents generated.`);
      await load();
    } catch (err) {
      setError(err?.response?.data?.detail || 'PCAP analysis failed.');
    } finally {
      event.target.value = '';
    }
  };

  useEffect(() => { void load(); }, [load]);

  useEffect(() => {
    let active = true;
    const loadLive = async () => {
      try {
        const [available, status, replay, sessions] = await Promise.all([
          api.get('/unidirectional/live/interfaces'),
          api.get('/unidirectional/live/status'),
          api.get('/unidirectional/replay/pcap/status'),
          api.get('/unidirectional/live/sessions', { params: { limit: 10 } }),
        ]);
        if (!active) return;
        setInterfaces(available.data.interfaces || []);
        setInterfaceDetails(available.data.interface_details || []);
        setCanManageLiveCapture(available.data.can_manage === true);
        setCaptureConfigurationReason(available.data.configuration_reason || '');
        setCaptureProvider(available.data);
        setLiveInterface((value) => available.data.interfaces?.includes(value) ? value : '');
        setLiveStatus(status.data);
        setPcapReplay(replay.data);
        setLiveSessions(sessions.data.items || []);
        if (available.data.can_manage === true) {
          try {
            const { data: operations } = await api.get('/unidirectional/live/operations/status');
            if (active) setOperationsStatus(operations);
          } catch {
            if (active) setOperationsStatus(null);
          }
        } else {
          setOperationsStatus(null);
        }
        if (status.data.capture_session_id) {
          try {
            const { data: featureData } = await api.get(`/unidirectional/live/sessions/${status.data.capture_session_id}/features`);
            if (active) setFeatureRecords(featureData.items || []);
          } catch {
            if (active) setFeatureRecords([]);
          }
        } else {
          setFeatureRecords([]);
        }
      } catch {
        if (active) setLiveStatus(null);
      }
    };
    void loadLive();
    const timer = window.setInterval(loadLive, 3000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  useEffect(() => {
    let socket;
    let retry;
    let disposed = false;
    let generation = 0;
    const connect = async () => {
      const attempt = ++generation;
      try {
        const authenticatedSocket = await createTicketedWebSocket('/api/v1/ws/unidirectional');
        if (disposed || attempt !== generation) { authenticatedSocket.close(); return; }
        socket = authenticatedSocket;
      } catch {
        if (!disposed) retry = window.setTimeout(connect, 1500);
        return;
      }
      socket.onopen = () => socket.send('subscribe');
      socket.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data);
          if (message.channel === 'unidirectional_update') setData(message.payload);
          if (message.type === 'pcap_replay_packet') setPcapReplayPackets((items) => [message.payload, ...items].slice(0, 20));
          if (message.type === 'pcap_replay_flow_update') setPcapReplayFlows((items) => [message.payload, ...items].slice(0, 20));
          if (message.type === 'pcap_replay_state') setPcapReplay(message.payload);
          if (message.channel === 'unidirectional_alert' && /(?:_alert|^alert(?:_update)?$|^incident_update$)/.test(message.type || '')) {
            const alert = message.payload || message.data;
            if (alert && typeof alert === 'object' && !Array.isArray(alert)) {
              const eventKey = [
                alert.source_type || alert.sensor_mode || '',
                alert.capture_id || alert.source_run_id || '',
                alert.alert_id || alert.incident_id || alert.flow_id || `${message.type}:${alert.timestamp || ''}`,
              ].join(':');
              setDetectorAlerts((items) => {
                const index = items.findIndex((item) => item.event_key === eventKey);
                const event = { ...alert, event_key: eventKey, event_type: message.type };
                if (index < 0) return [event, ...items].slice(0, 30);
                const updated = [...items];
                updated[index] = event;
                return updated;
              });
            }
          }
        } catch { /* Ignore malformed telemetry messages. */ }
      };
      socket.onclose = () => { if (!disposed) retry = window.setTimeout(connect, 1500); };
    };
    void connect();
    return () => { disposed = true; generation += 1; window.clearTimeout(retry); socket?.close(); };
  }, []);

  const liveControl = async (operation) => {
    try {
      const { data: result } = await api.post(
        `/unidirectional/live/${operation}`,
        operation === 'start' ? { interface: liveInterface } : undefined,
      );
      setLiveStatus(result);
      setError(result.request_error || result.error || '');
    } catch (err) {
      setError(err?.response?.data?.detail || 'Unable to update passive live ingestion.');
    }
  };

  const verifyCaptureAccess = async () => {
    if (!liveInterface) return;
    setPreflightBusy(true);
    try {
      const { data: result } = await api.post('/unidirectional/live/preflight', { interface: liveInterface });
      setPreflightResult(result);
      const { data: status } = await api.get('/unidirectional/live/status');
      setLiveStatus(status);
      setError('');
    } catch (err) {
      setError(err?.response?.data?.detail || 'Capture access preflight failed.');
    } finally {
      setPreflightBusy(false);
    }
  };

  const updateInterfaceApproval = async (interfaceId, approved) => {
    setApprovalBusy(interfaceId);
    try {
      await api.put('/unidirectional/live/interfaces/approval', { interface_id: interfaceId, approved });
      const { data: refreshed } = await api.get('/unidirectional/live/interfaces');
      setInterfaces(refreshed.interfaces || []);
      setInterfaceDetails(refreshed.interface_details || []);
      setCaptureProvider(refreshed);
      setCaptureConfigurationReason(refreshed.configuration_reason || '');
      setLiveInterface((value) => refreshed.interfaces?.includes(value) ? value : '');
      setError('');
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Interface approval could not be updated.');
    } finally {
      setApprovalBusy('');
    }
  };

  const controlPcapReplay = async (operation) => {
    try {
      let response;
      if (operation === 'start') {
        if (!pcapReplayFile) {
          setError('Select a PCAP or PCAPNG file before starting offline replay.');
          return;
        }
        const form = new FormData();
        form.append('file', pcapReplayFile);
        form.append('speed', String(pcapReplaySpeed));
        response = await api.post('/unidirectional/replay/pcap/start', form);
        setPcapReplayFile(null);
        if (pcapReplayInput.current) pcapReplayInput.current.value = '';
        setPcapReplayPackets([]);
        setPcapReplayFlows([]);
      } else {
        response = await api.post(`/unidirectional/replay/pcap/${operation}`);
      }
      setPcapReplay(response.data);
      setError('');
    } catch (err) {
      setError(err?.response?.data?.detail || 'Unable to control offline PCAP replay.');
    }
  };

  const traffic = data?.traffic || {};
  const liveMetrics = traffic.sources?.live_sensor || {};
  const replayMetrics = traffic.sources?.pcap_replay || {};
  const simulation = data?.simulation || {};
  const airGap = data?.air_gap || {};
  const flowRows = data?.flows || [];
  const alerts = data?.alerts || [];
  const demoAlerts = simulation.demo_alerts || [];

  return (
    <AppShell>
      <div className="space-y-5">
        <div className="glass-card content-surface p-5 border border-cyan/25">
          <div className="flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between">
            <div>
              <p className="text-xs uppercase tracking-[.28em] text-white/45">Passive metadata analysis</p>
              <h1 className="font-display text-3xl md:text-4xl text-cyan mt-2">Unidirectional Defense</h1>
              <p className="text-white/65 mt-2 max-w-3xl">Rule-based analysis of packet metadata from selected captures and configured passive sources. Physical one-way isolation is not verifiable by this software. Demo scenarios remain separate and labeled DEMO / SIMULATED.</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <label className="px-3 py-2 rounded border border-cyan/40 text-cyan cursor-pointer">
                <FileUp size={16} className="inline mr-1" /> Analyze PCAP
                <input className="hidden" type="file" accept=".pcap,.pcapng,.cap" onChange={uploadPcap} />
              </label>
              <button onClick={() => controlDemo('start', { scenario, speed })} className="px-4 py-2 rounded bg-cyan text-black font-semibold inline-flex gap-2"><Play size={16} />Start demo</button>
              <button onClick={() => controlDemo('pause')} className="px-3 py-2 rounded border border-warning/40 text-warning"><Pause size={16} /></button>
              <button onClick={() => controlDemo('stop')} className="px-3 py-2 rounded border border-danger/40 text-danger"><Square size={16} /></button>
              <button onClick={() => controlDemo('reset')} className="px-3 py-2 rounded border border-white/20 text-white/75"><RotateCcw size={16} /></button>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            {scenarios.map(([id, label]) => <button key={id} onClick={() => setScenario(id)} className={`rounded-full px-3 py-1 text-xs border ${scenario === id ? 'border-cyan bg-cyan/15 text-cyan' : 'border-white/15 text-white/65'}`}>{label}</button>)}
            {[0.5, 1, 2, 5].map((value) => <button key={value} onClick={() => setSpeed(value)} className={`rounded-full px-3 py-1 text-xs border ${speed === value ? 'border-lime bg-lime/10 text-lime' : 'border-white/15 text-white/65'}`}>{value}x</button>)}
          </div>
        </div>

        {error && <div className="rounded-xl border border-danger/40 bg-danger/10 p-3 text-danger">{error}</div>}

        {canManageLiveCapture && <section className="glass-card border border-cyan/25 p-4" aria-label="Live operations readiness">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="text-xs uppercase tracking-[.2em] text-white/45">Administrator operations</p>
              <h2 className="mt-1 font-display text-xl text-cyan">Live Operations Readiness</h2>
              <p className="mt-1 max-w-3xl text-xs leading-5 text-white/55">Read-only health snapshot. Starting capture remains an explicit action below; unconfigured detectors stay stopped. Offline replay and demo data are reported separately.</p>
            </div>
            <span className={`rounded border px-2 py-1 text-xs ${operationsStatus?.backend === 'RESPONDING' ? 'border-lime/40 text-lime' : 'border-warning/40 text-warning'}`}>
              Backend: {operationsStatus?.backend || 'UNAVAILABLE'}
            </span>
          </div>
          <div className="mt-3 grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded border border-white/10 bg-black/20 p-2"><span className="text-white/45">Database</span><p className="mt-1 text-cyan">{operationsStatus?.database?.state || 'UNAVAILABLE'}</p></div>
            <div className="rounded border border-white/10 bg-black/20 p-2"><span className="text-white/45">Capture provider</span><p className="mt-1 text-cyan">{operationsStatus?.capture?.provider?.provider || 'UNAVAILABLE'} · {operationsStatus?.capture?.provider?.available ? 'AVAILABLE' : 'UNAVAILABLE'}</p><p className="mt-1 text-white/45">Permission: {operationsStatus?.capture?.provider?.permission_status || 'UNVERIFIED'}</p></div>
            <div className="rounded border border-white/10 bg-black/20 p-2"><span className="text-white/45">Approved interfaces</span><p className="mt-1 text-cyan">{operationsStatus?.capture?.approved_interface_count ?? 'Unavailable'}</p></div>
            <div className="rounded border border-white/10 bg-black/20 p-2"><span className="text-white/45">Active workers</span><p className="mt-1 text-cyan">{operationsStatus?.active_worker_count ?? 'Unavailable'}</p><p className="mt-1 text-white/45">Startup: {operationsStatus?.automatic_startup || 'Unknown'}</p></div>
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {Object.entries(operationsStatus?.components || {}).map(([key, component]) => <div key={key} className="rounded border border-white/10 bg-black/20 p-2">
              <div className="flex items-start justify-between gap-2"><span className="text-xs text-white/65">{component.name}</span><span className={`shrink-0 text-[10px] ${['ACTIVE', 'READY'].includes(component.state) ? 'text-lime' : ['UNCONFIGURED', 'NO_INTELLIGENCE_IMPORTED', 'STOPPED'].includes(component.state) ? 'text-warning' : 'text-white/45'}`}>{component.state}</span></div>
              {component.source && <p className="mt-1 text-[10px] text-white/40">Source: {component.source}</p>}
              {['feature_3', 'feature_4', 'feature_5', 'feature_6', 'feature_7', 'feature_8'].includes(key) && <div className="mt-2 space-y-1 border-t border-white/10 pt-2 text-[10px] text-white/50">
                <p>Configuration: {component.configuration_status || 'Unavailable'} · Enabled: {component.enabled == null ? 'Unavailable' : component.enabled ? 'Yes' : 'No'}</p>
                <p>Worker: {component.worker_status || 'Unavailable'} · Active workers: {component.worker_count ?? 'Unavailable'}</p>
                <p>Records received / processed: {component.records_received ?? 'Unavailable'} / {component.records_processed ?? 'Unavailable'}</p>
                <p>Shared queue depth / capacity / drops: {component.queue_depth ?? 'Unavailable'} / {component.queue_capacity ?? 'Unavailable'} / {component.queue_drops ?? 'Unavailable'}</p>
                <p>Processing errors: {component.processing_errors ?? 'Unavailable'}</p>
                <p>Last processed observation: {component.last_processed_observation_timestamp || 'Unavailable'}</p>
                <p>Alerts: {component.alerts_generated ?? 'Unavailable'} · {component.alert_state || 'Unavailable'}</p>
                <p>Dispatch accepted / not accepted / errors: {component.dispatch?.handoff_accepted ?? 'Unavailable'} / {component.dispatch?.handoff_not_accepted ?? 'Unavailable'} / {component.dispatch?.dispatch_errors ?? 'Unavailable'}</p>
              </div>}
              {component.records_processed != null && <p className="mt-1 text-[10px] text-white/40">Records: {component.records_processed}</p>}
              {component.reason && <p className="mt-1 text-[10px] leading-4 text-white/45">{component.reason}</p>}
            </div>)}
            {!operationsStatus && <p className="text-xs text-warning">Readiness details are unavailable. Check the backend connection and administrator session.</p>}
          </div>
          <p className="mt-3 text-[10px] text-white/40">Feature 10 live IOC matching, automatic Feature 11 correlation, continuous Feature 12 sampling and scheduled Feature 13 checks are labeled by their actual integration state. Physical one-way isolation is not verified by software.</p>
        </section>}

        <section className="glass-card border border-cyan/20 p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <p className="text-xs uppercase tracking-[.2em] text-white/45">Live sensor</p>
              <h2 className="mt-1 font-display text-xl text-cyan">Npcap passive capture</h2>
              <p className="mt-1 max-w-3xl text-xs leading-5 text-white/55">Choose a detected, connected adapter. Administrators must explicitly approve it before capture. This local Wi-Fi adapter is not physically receive-only and does not provide network-wide visibility.</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <select value={liveInterface} onChange={(event) => setLiveInterface(event.target.value)} className="rounded border border-white/20 bg-black/30 px-3 py-2 text-sm text-white">
                <option value="">Select approved interface</option>
                {interfaceDetails.filter((item) => item.approved && item.eligible).map((item) => <option key={item.identifier} value={item.identifier}>{item.display_name} · {item.identifier}</option>)}
              </select>
              <button disabled={!canManageLiveCapture || !liveInterface || preflightBusy || activeCaptureStates.includes(liveStatus?.status)} onClick={verifyCaptureAccess} className="rounded border border-cyan/40 px-3 py-2 text-sm text-cyan disabled:opacity-40">{preflightBusy ? 'Checking access…' : 'Verify capture access'}</button>
              <button disabled={!canManageLiveCapture || !liveInterface || activeCaptureStates.includes(liveStatus?.status)} onClick={() => liveControl('start')} className="rounded border border-lime/40 px-3 py-2 text-sm text-lime disabled:opacity-40">Start passive capture</button>
              <button disabled={!canManageLiveCapture || !activeCaptureStates.includes(liveStatus?.status)} onClick={() => liveControl('stop')} className="rounded border border-danger/40 px-3 py-2 text-sm text-danger disabled:opacity-40">Stop capture</button>
            </div>
          </div>
          <p className="mt-3 text-xs text-cyan">STATUS: {liveStatus?.ui_state || (captureProvider?.available ? 'STOPPED' : 'PROVIDER_UNAVAILABLE')} · session: {liveStatus?.capture_session_id || 'None'} · duration: {liveStatus?.metrics?.duration_seconds == null ? 'Unavailable' : `${liveStatus.metrics.duration_seconds}s`}</p>
          {!canManageLiveCapture && <p className="mt-2 text-sm text-warning">Administrator access is required to approve an interface and start or stop capture.</p>}
          {captureConfigurationReason && <p className="mt-2 text-sm text-warning">{captureConfigurationReason}</p>}
          {liveStatus?.error && <p role="status" className="mt-2 text-sm text-warning">{liveStatus.error}</p>}
          {preflightResult && <p role="status" className={`mt-2 text-sm ${preflightResult.status === 'CAPTURE_ACCESS_VERIFIED' ? 'text-lime' : 'text-warning'}`}>Capture access: {preflightResult.status} · {preflightResult.reason}</p>}
          <div className="mt-3 grid gap-2 text-xs text-white/65 sm:grid-cols-2 lg:grid-cols-3">
            <p>Provider: <span className="text-cyan">{captureProvider?.provider || 'Unavailable'}</span>{captureProvider?.provider_version ? ` · ${captureProvider.provider_version}` : ''}</p>
            <p>Provider availability: <span className={captureProvider?.available ? 'text-lime' : 'text-warning'}>{captureProvider?.available ? 'Available' : 'Unavailable'}</span></p>
            <p>Capture permission: <span className="text-cyan">{liveStatus?.provider?.permission_status || captureProvider?.permission_status || 'Unverified'}</span></p>
            <p>Packets received / processed: <span className="text-cyan">{liveStatus?.metrics?.packets_received ?? 'Unavailable'} / {liveStatus?.metrics?.packets_processed ?? 'Unavailable'}</span></p>
            <p>Bytes received: <span className="text-cyan">{liveStatus?.metrics?.bytes_received ?? 'Unavailable'}</span></p>
            <p>Validated / queue drops: <span className="text-cyan">{liveStatus?.metrics?.packets_validated ?? 'Unavailable'} / {liveStatus?.metrics?.queue_drops ?? 'Unavailable'}</span></p>
            <p>Provider drops: <span className="text-cyan">{liveStatus?.metrics?.provider_dropped_packets ?? 'Unavailable (provider does not report)'}</span></p>
            <p>Processing errors: <span className="text-cyan">{liveStatus?.metrics?.processing_errors ?? 'Unavailable'}</span></p>
            <p>Feature 2 live records: <span className="text-cyan">{liveStatus?.feature_records_count ?? 'Unavailable'}{liveStatus?.feature_records_truncated ? ' (retention cap reached)' : ''}</span></p>
            <p>Last received packet: <span className="text-cyan">{liveStatus?.last_received_packet_timestamp || 'No packet observed'}</span></p>
            <p>Started / stopped: <span className="text-cyan">{liveStatus?.session_started_at || 'Unavailable'} / {liveStatus?.session_stopped_at || 'Active or not stopped'}</span></p>
          </div>
          {captureProvider?.reason && <p className="mt-2 text-sm text-warning">{captureProvider.reason}</p>}
          {canManageLiveCapture && <div className="mt-4 rounded-lg border border-white/10 bg-black/20 p-3">
            <h3 className="text-xs font-semibold text-white/80">Detected interfaces and administrator approval</h3>
            <div className="mt-2 space-y-2">
              {interfaceDetails.map((item) => <div key={item.identifier} className="flex flex-col justify-between gap-2 rounded border border-white/10 p-2 sm:flex-row sm:items-center">
                <div className="min-w-0"><p className="text-xs text-white/80">{item.display_name} · {item.connected === true ? 'Connected' : item.connected === false ? 'Disconnected' : 'Link state unavailable'} · {item.loopback ? 'Loopback' : 'Non-loopback'} · {item.capture_access_status || 'ACCESS_NOT_TESTED'}</p><p className="mt-1 break-all font-mono text-[10px] text-white/40">{item.identifier}</p></div>
                {item.approval_source === 'DEPLOYMENT' ? <span className="text-[10px] text-cyan">Deployment approved</span> : <button disabled={approvalBusy === item.identifier || (!item.approved && !item.eligible)} onClick={() => updateInterfaceApproval(item.identifier, !item.approved)} className="shrink-0 rounded border border-white/15 px-2 py-1 text-xs text-white/75 disabled:opacity-40">{approvalBusy === item.identifier ? 'Saving…' : item.approved ? 'Revoke approval' : item.eligible ? 'Approve interface' : 'Not eligible'}</button>}
              </div>)}
              {!interfaceDetails.length && <p className="text-xs text-white/45">No Scapy interfaces were detected.</p>}
            </div>
          </div>}
          {captureProvider?.host_security_note && <p className="mt-3 text-xs text-warning">Host security: {captureProvider.host_security_note}</p>}
          {liveStatus?.capture_session_id && <div className="mt-4 rounded-lg border border-cyan/15 bg-black/20 p-3">
            <h3 className="text-xs font-semibold text-cyan">Feature 2 flow records from this live session</h3>
            <div className="mt-2 space-y-1">{featureRecords.slice(0, 5).map((record) => <p key={record.flow_id} className="break-all text-[10px] text-white/55">{record.flow_id} · {record.flow?.source_ip || 'Unknown'} → {record.flow?.destination_ip || 'Unknown'} · {record.flow?.protocol || 'Unknown'} · {record.feature_groups?.traffic_volume?.cumulative?.packet_count ?? '—'} packets</p>)}
              {!featureRecords.length && <p className="text-[10px] text-white/40">No Feature 2 flow records have been produced for this session yet.</p>}
            </div>
          </div>}
          <div className="mt-4 rounded-lg border border-white/10 bg-black/20 p-3">
            <h3 className="text-xs font-semibold text-white/80">Live capture session history</h3>
            <div className="mt-2 space-y-2">{liveSessions.map((session) => <div key={session.capture_session_id} className="flex flex-col justify-between gap-1 rounded border border-white/10 p-2 text-[10px] sm:flex-row"><span className="break-all text-white/60">{session.interface_name} · {session.capture_session_id} · {session.status} · {session.packets_received} packets / {session.bytes_received} bytes · Feature 2 records {session.feature_records_count}</span><span className="text-white/40">{session.started_at}{session.stopped_at ? ` → ${session.stopped_at}` : ' → active'}</span></div>)}
              {!liveSessions.length && <p className="text-[10px] text-white/40">No live capture sessions have been saved.</p>}
            </div>
          </div>
        </section>

        <section className="glass-card border border-lime/20 p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <p className="text-xs uppercase tracking-[.2em] text-white/45">Offline streaming verification</p>
              <h2 className="mt-1 font-display text-xl text-lime">PCAP replay · not a live sensor</h2>
              <p className="mt-1 text-xs text-white/55">Reads the selected capture packet by packet, retains capture timestamps, builds bounded feature windows, and submits completed flows to the detection engines.</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="cursor-pointer rounded border border-lime/40 px-3 py-2 text-sm text-lime">
                <FileUp size={15} className="mr-1 inline" /> Select PCAP
                <input ref={pcapReplayInput} className="hidden" type="file" accept=".pcap,.pcapng,.cap" onChange={(event) => setPcapReplayFile(event.target.files?.[0] || null)} />
              </label>
              <span className="max-w-52 truncate text-xs text-white/60">{pcapReplayFile?.name || pcapReplay?.file_name || 'No file selected'}</span>
              <select value={pcapReplaySpeed} onChange={(event) => setPcapReplaySpeed(Number(event.target.value))} className="rounded border border-white/20 bg-black/30 px-2 py-2 text-sm text-white">
                {[0, 1, 2, 5, 10, 100].map((value) => <option key={value} value={value}>{value === 0 ? 'As fast as possible' : `${value}×`}</option>)}
              </select>
              <button disabled={pcapReplay?.running || !pcapReplayFile} onClick={() => controlPcapReplay('start')} className="rounded border border-lime/40 px-3 py-2 text-sm text-lime disabled:opacity-40">Start replay</button>
              {pcapReplay?.state === 'RUNNING' && <button onClick={() => controlPcapReplay('pause')} className="rounded border border-warning/40 px-3 py-2 text-sm text-warning">Pause</button>}
              {pcapReplay?.state === 'PAUSED' && <button onClick={() => controlPcapReplay('resume')} className="rounded border border-cyan/40 px-3 py-2 text-sm text-cyan">Resume</button>}
              {pcapReplay?.running && <button onClick={() => controlPcapReplay('cancel')} className="rounded border border-danger/40 px-3 py-2 text-sm text-danger">Cancel</button>}
            </div>
          </div>
          <p className="mt-3 text-xs text-lime">State: {pcapReplay?.state || 'STOPPED'} | Packets: {pcapReplay?.metrics?.packets_processed ?? 0} | Feature windows: {pcapReplay?.metrics?.feature_windows_completed ?? 0} | Aggregated DDoS incidents: {pcapReplay?.metrics?.alerts_generated ?? 0} | DDoS incident updates: {pcapReplay?.metrics?.alerts_updated ?? 0} | Recon incidents: {pcapReplay?.metrics?.reconnaissance?.alerts_generated ?? 0}</p>
          {pcapReplay?.error && <p role="status" className="mt-2 text-sm text-warning">{pcapReplay.error}</p>}
          {pcapReplay?.metrics && <p className="mt-1 text-xs text-white/55">Replay processing throughput: {pcapReplay.metrics.processing_packets_per_second ?? pcapReplay.metrics.packets_per_second ?? 'Unavailable'} packets/s | {pcapReplay.metrics.megabits_per_second ?? 'Unavailable'} Mbps (backend wall-clock processing, not capture-time traffic rate) | capture timestamp span {pcapReplay.metrics.capture_timestamp_span_seconds ?? 'Unavailable'}s | avg packet processing {pcapReplay.metrics.average_packet_processing_latency_ms ?? 'Unavailable'} ms | peak sampled process working set {pcapReplay.metrics.process_working_set_peak_sampled_bytes ?? 'Unavailable'} bytes | queue peak {pcapReplay.metrics.queue_depth_peak_sampled ?? 'Unavailable'} | dropped records {pcapReplay.metrics.queue_drops_total ?? 'Unavailable'}</p>}
          {pcapReplay?.file_sha256 && <p className="mt-1 break-all text-[10px] text-white/40">Dataset SHA-256: {pcapReplay.file_sha256}</p>}
          <div className="mt-3 grid gap-3 md:grid-cols-2">
            <div className="rounded border border-white/10 bg-black/20 p-3">
              <p className="text-[10px] uppercase tracking-[.18em] text-white/45">Incremental packet stream · {pcapReplayPackets.length} recent</p>
              {pcapReplayPackets.slice(0, 5).map((item) => <p key={`${item.replay_id}-${item.packet_number}`} className="mt-1 truncate text-xs text-white/65">{item.timestamp_iso} · {item.source_ip || 'No IP'} → {item.destination_ip || 'No IP'} · {item.protocol} · {item.packet_size_bytes} B</p>)}
              {!pcapReplayPackets.length && <p className="mt-1 text-xs text-white/45">No replay packets published in this page session.</p>}
            </div>
            <div className="rounded border border-white/10 bg-black/20 p-3">
              <p className="text-[10px] uppercase tracking-[.18em] text-white/45">Incremental flow feature updates · {pcapReplayFlows.length} recent</p>
              {pcapReplayFlows.slice(0, 5).map((item) => {
                const feature = item.feature_record;
                return <p key={`${item.replay_id}-${feature?.flow_id}`} className="mt-1 truncate text-xs text-white/65">{feature?.timestamp || 'Capture time unavailable'} · {feature?.flow?.source_ip || 'No IP'} → {feature?.flow?.destination_ip || 'No IP'} · {feature?.flow?.protocol || 'Unknown protocol'} · {feature?.feature_groups?.traffic_volume?.cumulative?.packet_count ?? '—'} packets</p>;
              })}
              {!pcapReplayFlows.length && <p className="mt-1 text-xs text-white/45">Waiting for parsed flow feature updates.</p>}
            </div>
          </div>
        </section>

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          {[
            ['READ-ONLY PROCESSING', airGap.read_only === true ? 'YES' : 'Unavailable'],
            ['DIRECTION', airGap.direction ?? 'Unavailable'],
            ['RETURN PATH', airGap.return_path ?? 'Unavailable'],
            ['ACTIVE PROBES', airGap.active_probes ?? 'Unavailable'],
            ['PAYLOAD HANDLING', airGap.payload_decryption ?? 'Unavailable'],
          ].map(([label, value]) => <div key={label} className="glass-card p-3 border border-white/10"><p className="text-[10px] tracking-[.2em] text-white/45">{label}</p><p className="text-cyan mt-1 font-semibold">{value}</p></div>)}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <KpiCard title="Live sensor packets / sec" value={liveMetrics.packets_per_second ?? 'Unavailable'} />
          <KpiCard title="Live sensor bytes / sec" value={liveMetrics.bytes_per_second ?? 'Unavailable'} />
          <KpiCard title="Retained flows" value={traffic.retained_flows ?? 'Unavailable'} />
          <KpiCard title="Live sensor detections" value={liveMetrics.alerts_generated ?? 0} accent="cyan" subtitle={`PCAP replay: ${replayMetrics.alerts_generated ?? 0} detections separately`} />
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="glass-card p-4 xl:col-span-2">
            <div className="flex justify-between gap-3">
              <div><p className="text-xs uppercase tracking-[.2em] text-white/45">Observed flow stream</p><h2 className="font-display text-xl text-cyan mt-1">Ingress metadata</h2></div>
              <span className="text-sm text-white/55">Demo: {simulation.mode || 'STOPPED'} · {simulation.scenario || 'none'}</span>
            </div>
            <div className="mt-4 max-h-[360px] overflow-auto">
              <table className="w-full min-w-[620px] text-sm">
                <thead className="text-left text-white/40"><tr><th>Time</th><th>Origin</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Bytes</th><th>Rate</th></tr></thead>
                <tbody>
                  {flowRows.map((flow) => <tr key={`${flow.flow_id}-${flow.timestamp}`} className="border-t border-white/10 text-white/75"><td className="py-2">{flow.timestamp ? new Date(flow.timestamp).toLocaleTimeString() : 'Unavailable'}</td><td>{flow.source_kind === 'sih_replay' ? 'PCAP REPLAY' : flow.source_kind === 'live_passive_feed' ? 'LIVE SENSOR' : flow.source_kind || 'Unavailable'}</td><td>{flow.source_ip}</td><td>{flow.destination_ip}</td><td className="text-cyan">{flow.protocol}</td><td>{flow.byte_count ?? 'Unavailable'}</td><td className="text-lime">{flow.packets_per_second == null ? 'Unavailable' : `${Number(flow.packets_per_second).toFixed(2)} pps`}</td></tr>)}
                </tbody>
              </table>
              {!flowRows.length && <p className="mt-3 text-sm text-white/55">No observed flows are available.</p>}
            </div>
          </div>
          <div className="glass-card p-4">
            <p className="text-xs uppercase tracking-[.2em] text-white/45">Processing boundary</p>
            <h2 className="font-display text-xl text-lime mt-1">Software capability</h2>
            <div className="mt-4 space-y-2 text-sm text-white/70">
              <p>Input: selected capture or configured passive interface</p>
              <p>Analysis: normalized metadata only</p>
              <p>Transmit and active scan methods: not implemented in this service</p>
              <p>Physical one-way isolation: not verified by software</p>
            </div>
            <div className="mt-5 rounded-xl border border-white/10 bg-black/20 p-3 text-xs text-white/60"><ShieldCheck size={14} className="inline text-lime mr-2" />Payload decryption is not performed.</div>
          </div>
        </div>

        <div className="glass-card p-4">
          <p className="text-xs uppercase tracking-[.2em] text-white/45">Threat investigation queue</p>
          <h2 className="font-display text-xl text-warning mt-1">Detection evidence</h2>
          <div className="mt-4 space-y-3">
            {alerts.map((alert) => (
              <div key={alert.alert_id} className="rounded-xl border border-white/10 bg-black/25 p-3">
                <div className="flex flex-wrap justify-between gap-2">
                  <p className="text-white font-medium">{alert.threat_class}</p>
                  <span className={`rounded-full border px-2 py-0.5 text-xs ${tone[alert.severity] || 'text-white/70 border-white/20'}`}>{alert.severity}</span>
                  <span className="text-[10px] text-white/50">Heuristic evidence score {Math.round(alert.confidence * 1000) / 10}% | not a calibrated probability</span>
                  <span className={`rounded border px-2 py-0.5 text-[10px] ${alert.source_kind === 'sih_replay' ? 'border-lime/30 text-lime' : 'border-cyan/30 text-cyan'}`}>{alert.source_kind === 'sih_replay' ? 'PCAP REPLAY · OFFLINE' : alert.source_kind === 'live_passive_feed' ? 'LIVE SENSOR' : 'SENTINELAI DETECTION'}</span>
                </div>
                <p className="text-white/55 text-sm mt-1">Time: {alert.timestamp || 'Unavailable'} · Flow ID: {alert.flow_id || 'Unavailable'}</p>
                <p className="text-white/55 text-sm mt-1">{alert.source || 'Unavailable'} → {alert.destination || 'Unavailable'} · {alert.protocol || 'Unavailable'}</p>
                <p className="text-white/75 text-sm mt-2">{JSON.stringify(alert.evidence?.signals || [])}</p>
                <p className="text-cyan text-xs mt-2">Supporting features: {JSON.stringify(alert.supporting_features || alert.evidence?.supporting_features || [])}</p>
                <p className="text-cyan text-xs mt-2">{alert.model || 'Model unavailable'} · {alert.detection_method || 'Method unavailable'}</p>
              </div>
            ))}
            {!alerts.length && <p className="text-white/50 text-sm">No observed detections are available.</p>}
          </div>
          <div className="mt-5 border-t border-white/10 pt-4">
            <h3 className="text-sm font-semibold text-cyan">Feature 3–8 detector alerts · recent WebSocket events</h3>
            <div className="mt-3 space-y-3">
              {detectorAlerts.map((alert) => (
                <details key={alert.event_key} className="rounded-lg border border-white/10 bg-black/25 p-3">
                  <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 text-sm text-white/80">
                    <span>{alert.threat_class || alert.detection_category || alert.alert_type || alert.event_type}</span>
                    <span className="text-xs text-white/55">{alert.severity || 'Severity unavailable'} · {alert.source_type || alert.sensor_mode || 'Source unavailable'}</span>
                  </summary>
                  <p className="mt-2 break-all text-xs text-white/50">Capture: {alert.capture_id || 'Unavailable'} · Run: {alert.source_run_id || 'Unavailable'} · Observed: {alert.timestamp || alert.last_observation || 'Unavailable'}</p>
                  <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words text-[10px] text-cyan/80">{JSON.stringify(alert.evidence || alert, null, 2)}</pre>
                </details>
              ))}
              {!detectorAlerts.length && <p className="text-xs text-white/45">No Feature 3–8 alert events received in this page session. This stream is not a backfill of stored history.</p>}
            </div>
          </div>
        </div>

        {demoAlerts.length > 0 && <section className="glass-card border border-amber-300/20 p-4"><p className="text-xs uppercase tracking-[.2em] text-amber-200">DEMO / SIMULATED · excluded from observed detections</p><h2 className="font-display text-xl text-amber-100 mt-1">Scenario alerts</h2><div className="mt-3 space-y-2">{demoAlerts.map((alert) => <div key={alert.alert_id} className="rounded border border-amber-200/10 bg-black/20 p-3"><p className="font-medium text-white">{alert.threat_class} · {alert.severity} · {Math.round(alert.confidence * 100)}%</p><p className="mt-1 text-xs text-white/60">{alert.description || alert.recommended_action}</p><p className="mt-1 text-xs text-amber-100/70">{JSON.stringify(alert.supporting_features || alert.evidence?.signals || [])}</p></div>)}</div></section>}
      </div>
    </AppShell>
  );
}
