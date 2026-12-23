import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, ArrowLeft, ChevronLeft, ChevronRight, FileUp, RefreshCw, ShieldCheck, Square } from 'lucide-react';
import { Link } from 'react-router-dom';
import AppShell from '../components/AppShell';
import { api } from '../lib/api';
import { ROUTES } from '../lib/routes';

const ACTIVE_STATES = new Set(['QUEUED', 'PROCESSING']);
const formatBytes = (value) => {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return '—';
  const bytes = Number(value) || 0;
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let scaled = bytes / 1024;
  let unit = units[0];
  for (let index = 1; scaled >= 1024 && index < units.length; index += 1) {
    scaled /= 1024;
    unit = units[index];
  }
  return `${scaled.toFixed(scaled >= 10 ? 1 : 2)} ${unit}`;
};
const formatTime = (value) => value ? new Date(value).toLocaleString() : '—';
const statusTone = (status) => status === 'COMPLETED' ? 'text-lime border-lime/30 bg-lime/10'
  : status === 'COMPLETED_WITH_ERRORS' || status === 'CANCELLED' ? 'text-warning border-warning/30 bg-warning/10'
    : status === 'FAILED' ? 'text-danger border-danger/30 bg-danger/10'
      : 'text-cyan border-cyan/30 bg-cyan/10';

export default function TrafficIngestion() {
  const fileInput = useRef(null);
  const captureStatus = useRef(null);
  const [health, setHealth] = useState(null);
  const [history, setHistory] = useState([]);
  const [capture, setCapture] = useState(null);
  const [selectedId, setSelectedId] = useState('');
  const [packetPage, setPacketPage] = useState(1);
  const [packetData, setPacketData] = useState({ items: [], total_items: 0, total_pages: 0, truncated: false });
  const [uploadProgress, setUploadProgress] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [packetLoading, setPacketLoading] = useState(false);
  const [error, setError] = useState('');

  const refreshHealth = useCallback(async () => {
    try {
      const { data } = await api.get('/unidirectional/captures/health');
      setHealth(data);
    } catch (requestError) {
      const reason = requestError?.response?.data?.detail || requestError?.message || 'Health endpoint request failed';
      setHealth({ status: 'unavailable', parser: 'unknown', metadata_storage: 'unknown', database: 'unknown', reason });
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      const { data } = await api.get('/unidirectional/captures');
      const items = data.items || [];
      setHistory(items);
      setError('');
      return items;
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Capture history is unavailable.');
      return [];
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshCapture = useCallback(async (captureId) => {
    if (!captureId) return null;
    try {
      const { data } = await api.get(`/unidirectional/captures/${captureId}`);
      captureStatus.current = data.status;
      setCapture(data);
      return data;
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Capture details are unavailable.');
      return null;
    }
  }, []);

  const refreshPackets = useCallback(async (captureId, page, showLoading = true) => {
    if (!captureId) {
      setPacketData({ items: [], total_items: 0, total_pages: 0, truncated: false });
      return;
    }
    if (showLoading) setPacketLoading(true);
    try {
      const { data } = await api.get(`/unidirectional/captures/${captureId}/packets`, {
        params: { page, page_size: 50 },
      });
      setPacketData(data);
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Packet metadata could not be loaded.');
      setPacketData({ items: [], total_items: 0, total_pages: 0, truncated: false });
    } finally {
      if (showLoading) setPacketLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
    void refreshHistory().then((items) => {
      if (items.length) setSelectedId(items[0].capture_id);
    });
  }, [refreshHealth, refreshHistory]);

  useEffect(() => {
    if (!selectedId) {
      setCapture(null);
      setPacketData({ items: [], total_items: 0, total_pages: 0, truncated: false });
      return undefined;
    }
    let active = true;
    const load = async () => {
      const result = await refreshCapture(selectedId);
      if (!active) return;
      await refreshHistory();
      await refreshHealth();
      if (result) await refreshPackets(selectedId, packetPage, !ACTIVE_STATES.has(result.status));
    };
    void load();
    const timer = window.setInterval(() => {
      if (ACTIVE_STATES.has(captureStatus.current)) void load();
    }, 1500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [selectedId, packetPage, refreshCapture, refreshHistory, refreshPackets]);

  const selectCapture = (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setError('');
    setSelectedFile(file);
    event.target.value = '';
  };

  const uploadCapture = async () => {
    const file = selectedFile;
    if (!file) return;
    setUploadProgress(0);
    const form = new FormData();
    form.append('file', file);
    try {
      const { data } = await api.post('/unidirectional/captures', form, {
        timeout: 0,
        onUploadProgress: (progressEvent) => {
          if (progressEvent.total) {
            setUploadProgress(Math.min(100, Math.round((progressEvent.loaded / progressEvent.total) * 100)));
          }
        },
      });
      setCapture(data);
      captureStatus.current = data.status;
      setSelectedId(data.capture_id);
      setPacketPage(1);
      setSelectedFile(null);
      await refreshHistory();
      await refreshHealth();
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Capture upload failed.');
    } finally {
      setUploadProgress(null);
    }
  };

  const cancelCapture = async () => {
    if (!capture?.capture_id) return;
    try {
      await api.post(`/unidirectional/captures/${capture.capture_id}/cancel`);
      setError('Cancellation requested. The parser will stop at the next packet boundary.');
    } catch (requestError) {
      setError(requestError?.response?.data?.detail || 'Capture cancellation failed.');
    }
  };

  const active = capture && ACTIVE_STATES.has(capture.status);
  const uploadBlockReason = !health
    ? 'Checking ingestion service health.'
    : health.status !== 'healthy'
      ? health.reason || health.parser_reason || health.metadata_storage_reason || health.database_reason || 'Ingestion service is unavailable.'
      : active
        ? 'Wait for the active capture to finish or cancel it before starting another upload.'
        : health.active_capture_id && health.active_capture_id !== selectedId
          ? 'Another capture is processing on this ingestion service.'
          : null;
  const protocols = Object.entries(capture?.protocol_distribution || {}).sort((left, right) => right[1] - left[1]);
  const largestProtocol = Math.max(1, ...protocols.map(([, count]) => count));

  return (
    <AppShell>
      <main className="space-y-5 pb-6">
        <header className="glass-card content-surface border border-cyan/25 p-5">
          <Link to={ROUTES.unidirectionalConsole} className="inline-flex items-center gap-2 text-xs text-white/55 hover:text-cyan">
            <ArrowLeft size={14} /> Unidirectional Defense
          </Link>
          <div className="mt-3 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
            <div>
              <p className="text-xs uppercase tracking-[.28em] text-white/45">FEATURE 1</p>
              <h1 className="mt-2 font-display text-3xl text-cyan md:text-4xl">Passive Traffic Ingestion</h1>
              <p className="mt-2 max-w-3xl text-sm text-white/65">Stream PCAP and PCAPNG records into a read-only metadata pipeline. Packet payloads and original capture files are discarded after processing.</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input ref={fileInput} className="hidden" type="file" accept=".pcap,.pcapng,.cap" onChange={selectCapture} />
              <button
                type="button"
                onClick={() => fileInput.current?.click()}
                className="inline-flex items-center gap-2 rounded border border-cyan/40 px-4 py-2 text-sm font-semibold text-cyan hover:bg-cyan/10 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <FileUp size={16} /> Select capture
              </button>
              {selectedFile && <button type="button" disabled={Boolean(uploadBlockReason) || uploadProgress !== null} onClick={uploadCapture} className="inline-flex items-center gap-2 rounded bg-cyan px-4 py-2 text-sm font-semibold text-black disabled:cursor-not-allowed disabled:opacity-40"><FileUp size={16} /> Upload capture</button>}
              <button type="button" onClick={() => { void refreshHistory(); void refreshHealth(); }} className="inline-flex items-center gap-2 rounded border border-white/15 px-3 py-2 text-sm text-white/70 hover:border-cyan/40 hover:text-cyan">
                <RefreshCw size={15} /> Refresh
              </button>
            </div>
          </div>
          {selectedFile && <div className="mt-3 flex flex-wrap items-center gap-2 rounded border border-cyan/20 bg-black/20 px-3 py-2 text-xs"><span className="font-medium text-white">Selected file:</span><span className="max-w-[70vw] truncate text-cyan" title={selectedFile.name}>{selectedFile.name}</span><span className="text-white/50">{formatBytes(selectedFile.size)}</span><button type="button" onClick={() => setSelectedFile(null)} className="ml-auto text-white/45 hover:text-white">Remove</button></div>}
          {uploadBlockReason && <p className="mt-2 text-xs text-warning" role="status">Upload unavailable: {uploadBlockReason}</p>}
          {uploadProgress !== null && (
            <div className="mt-4" aria-live="polite">
              <div className="mb-1 flex justify-between text-xs text-white/60"><span>Uploading capture</span><span>{uploadProgress}%</span></div>
              <div className="h-2 overflow-hidden rounded-full bg-white/10"><div className="h-full bg-cyan transition-all" style={{ width: `${uploadProgress}%` }} /></div>
            </div>
          )}
        </header>

        {error && <div role="status" className="rounded-xl border border-warning/30 bg-warning/10 p-3 text-sm text-warning">{error}</div>}

        <section className="glass-card flex flex-col gap-3 border border-white/10 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <ShieldCheck size={19} className={health?.status === 'healthy' ? 'mt-0.5 text-lime' : 'mt-0.5 text-danger'} />
            <div>
              <h2 className="text-sm font-semibold text-white">Ingestion service: <span className={health?.status === 'healthy' ? 'text-lime' : 'text-danger'}>{health?.status || 'checking'}</span></h2>
              <p className="mt-1 text-xs text-white/50">Parser {health?.parser || 'checking'}{health?.parser_reason ? ` (${health.parser_reason})` : ''} · metadata storage {health?.metadata_storage || 'checking'}{health?.metadata_storage_reason ? ` (${health.metadata_storage_reason})` : ''} · database {health?.database || 'checking'}{health?.database_reason ? ` (${health.database_reason})` : ''} · passive read-only processing</p>
            </div>
          </div>
          <p className="text-xs text-white/50">Max upload {formatBytes(health?.max_upload_bytes)} · metadata retained for {health?.packet_metadata_limit == null ? '—' : Number(health.packet_metadata_limit).toLocaleString()} packets · history limit {health?.capture_retention_count ?? '—'}</p>
        </section>

        {capture && <>
          <section className="glass-card border border-cyan/20 p-4">
            <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
              <div className="min-w-0">
                <p className="text-xs uppercase tracking-[.2em] text-white/45">Selected capture</p>
                <h2 className="mt-1 truncate font-display text-xl text-white">{capture.file_name}</h2>
                <p className="mt-1 break-all text-xs text-white/40">ID {capture.capture_id} · uploaded {formatTime(capture.created_at)}</p>
              </div>
              <div className="flex items-center gap-2">
                <span className={`rounded-full border px-3 py-1 text-xs font-semibold ${statusTone(capture.status)}`}>{capture.status.replaceAll('_', ' ')}</span>
                {active && <button type="button" onClick={cancelCapture} className="inline-flex items-center gap-2 rounded border border-danger/40 px-3 py-1.5 text-sm text-danger hover:bg-danger/10"><Square size={14} /> Cancel</button>}
              </div>
            </div>
            {active && <div className="mt-4" aria-live="polite">
              <div className="mb-1 flex justify-between text-xs text-white/55"><span>Packet stream processing</span><span>{Math.round(capture.progress_percent || 0)}% · {formatBytes(capture.processed_bytes)} / {formatBytes(capture.file_size_bytes)}</span></div>
              <div className="h-2 overflow-hidden rounded-full bg-white/10"><div className="h-full bg-cyan transition-all" style={{ width: `${Math.min(100, capture.progress_percent || 0)}%` }} /></div>
            </div>}
            <div className="mt-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              {[
                ['Packets', Number(capture.packet_count || 0).toLocaleString()],
                ['Captured bytes', formatBytes(capture.byte_count)],
                ['Directional flows', Number(capture.flow_count || 0).toLocaleString()],
                ['Unique sources', Number(capture.unique_source_count || 0).toLocaleString()],
                ['Unique destinations', Number(capture.unique_destination_count || 0).toLocaleString()],
                ['Explorer records', Number(capture.packet_metadata_count || 0).toLocaleString()],
              ].map(([label, value]) => <div key={label} className="rounded-lg border border-white/10 bg-black/20 p-3"><p className="text-[10px] uppercase tracking-wider text-white/45">{label}</p><p className="mt-1 text-lg font-semibold text-cyan">{value}</p></div>)}
            </div>
            {capture.packet_metadata_truncated && <p className="mt-3 rounded border border-warning/25 bg-warning/5 p-2 text-xs text-warning">The capture was fully counted, but packet metadata retention reached the configured limit. The explorer contains the first {Number(capture.packet_metadata_count).toLocaleString()} packets.</p>}
            {capture.errors?.length > 0 && <div className="mt-3 rounded border border-warning/25 bg-warning/5 p-3"><h3 className="text-xs font-semibold text-warning">Processing issues ({capture.error_count})</h3><ul className="mt-2 space-y-1 text-xs text-white/65">{capture.errors.map((item, index) => <li key={`${index}-${item}`} className="break-words">{item}</li>)}</ul></div>}
          </section>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <section className="glass-card border border-white/10 p-4">
              <div className="flex items-center gap-2"><Activity size={16} className="text-cyan" /><div><p className="text-xs uppercase tracking-[.18em] text-white/45">Observed packet protocols</p><h2 className="mt-1 font-display text-lg text-white">Protocol distribution</h2></div></div>
              {protocols.length ? <div className="mt-4 space-y-3">{protocols.map(([protocol, count]) => <div key={protocol}>
                <div className="mb-1 flex justify-between text-xs"><span className="text-white/75">{protocol}</span><span className="text-white/50">{Number(count).toLocaleString()} · {capture.packet_count ? ((count / capture.packet_count) * 100).toFixed(1) : '0.0'}%</span></div>
                <div className="h-2 overflow-hidden rounded-full bg-white/10"><div className="h-full bg-cyan/80" style={{ width: `${(count / largestProtocol) * 100}%` }} /></div>
              </div>)}</div> : <p className="mt-4 text-sm text-white/45">Protocol counts appear as packets are parsed.</p>}
            </section>
            <section className="glass-card border border-white/10 p-4">
              <div><p className="text-xs uppercase tracking-[.18em] text-white/45">Observed direction only</p><h2 className="mt-1 font-display text-lg text-white">Largest directional flows</h2></div>
              {capture.flow_summaries?.length ? <div className="mt-3 max-h-72 space-y-2 overflow-auto">{capture.flow_summaries.slice(0, 20).map((flow) => <div key={flow.flow_id} className="rounded-lg border border-white/10 bg-black/20 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-xs font-semibold text-cyan">{flow.protocol} {flow.source_port || '—'} → {flow.destination_port || '—'}</span><span className="text-xs text-white/55">{Number(flow.packet_count).toLocaleString()} packets · {formatBytes(flow.byte_count)}</span></div>
                <p className="mt-1 break-all text-xs text-white/65">{flow.source_ip} → {flow.destination_ip}</p>
                <p className="mt-1 break-all font-mono text-[10px] text-white/30">{flow.flow_id}</p>
              </div>)}</div> : <p className="mt-4 text-sm text-white/45">No IP flows observed in this capture yet.</p>}
              <p className="mt-3 text-[11px] text-white/40">Flows preserve the packet’s observed source-to-destination direction; reverse packets are not required.</p>
            </section>
          </div>

          <section className="glass-card border border-white/10 p-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
              <div><p className="text-xs uppercase tracking-[.18em] text-white/45">Payload-free packet metadata</p><h2 className="mt-1 font-display text-xl text-white">Packet explorer</h2><p className="mt-1 text-xs text-white/45">Showing {packetData.total_items.toLocaleString()} retained packet records{capture.packet_metadata_truncated ? ` of ${Number(capture.packet_count).toLocaleString()} parsed` : ''}.</p></div>
              <div className="flex items-center gap-2 text-xs text-white/55"><button type="button" disabled={packetPage <= 1 || packetLoading} onClick={() => setPacketPage((value) => Math.max(1, value - 1))} className="rounded border border-white/15 p-2 disabled:opacity-35" aria-label="Previous page"><ChevronLeft size={15} /></button><span>Page {packetPage} / {Math.max(1, packetData.total_pages)}</span><button type="button" disabled={packetPage >= packetData.total_pages || packetLoading} onClick={() => setPacketPage((value) => value + 1)} className="rounded border border-white/15 p-2 disabled:opacity-35" aria-label="Next page"><ChevronRight size={15} /></button></div>
            </div>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[900px] text-left text-xs">
                <thead className="text-white/40"><tr><th className="pb-2 pr-3">#</th><th className="pb-2 pr-3">Timestamp (UTC)</th><th className="pb-2 pr-3">Source</th><th className="pb-2 pr-3">Destination</th><th className="pb-2 pr-3">Protocol</th><th className="pb-2 pr-3">TCP flags</th><th className="pb-2 pr-3">Size</th><th className="pb-2">Directional flow ID</th></tr></thead>
                <tbody>{packetData.items.map((packet) => <tr key={packet.packet_number} className="border-t border-white/10 text-white/70">
                  <td className="py-2 pr-3 text-white/45">{Number(packet.packet_number).toLocaleString()}</td><td className="py-2 pr-3 whitespace-nowrap">{formatTime(packet.timestamp)}</td><td className="py-2 pr-3">{packet.source_ip || '—'}{packet.source_port ? `:${packet.source_port}` : ''}</td><td className="py-2 pr-3">{packet.destination_ip || '—'}{packet.destination_port ? `:${packet.destination_port}` : ''}</td><td className="py-2 pr-3 text-cyan">{packet.protocol}</td><td className="py-2 pr-3">{packet.tcp_flags || '—'}</td><td className="py-2 pr-3">{formatBytes(packet.packet_size_bytes)}</td><td className="max-w-36 truncate py-2 font-mono text-[10px] text-white/35" title={packet.flow_id || ''}>{packet.flow_id || '—'}</td>
                </tr>)}</tbody>
              </table>
              {!packetLoading && packetData.items.length === 0 && <div className="py-10 text-center text-sm text-white/45">{active ? 'Packet records will appear as they are parsed.' : 'This capture has no retained packet metadata.'}</div>}
              {packetLoading && <div className="py-8 text-center text-sm text-white/45">Loading packet metadata…</div>}
            </div>
          </section>
        </>}

        <section className="glass-card border border-white/10 p-4">
          <div className="flex items-center justify-between gap-3"><div><p className="text-xs uppercase tracking-[.18em] text-white/45">Local capture records</p><h2 className="mt-1 font-display text-xl text-white">Ingestion history</h2></div><span className="text-xs text-white/40">{history.length} retained</span></div>
          {loading ? <p className="mt-4 text-sm text-white/45">Loading capture history…</p>
            : history.length === 0 ? <div className="mt-4 rounded-lg border border-dashed border-white/15 p-8 text-center"><FileUp size={22} className="mx-auto text-cyan/70" /><p className="mt-2 text-sm text-white/65">No captures have been ingested.</p><p className="mt-1 text-xs text-white/40">Select a PCAP or PCAPNG file to begin passive, metadata-only processing.</p></div>
              : <div className="mt-3 overflow-x-auto"><table className="w-full min-w-[700px] text-left text-sm"><thead className="text-xs text-white/40"><tr><th className="pb-2 pr-3">File</th><th className="pb-2 pr-3">Status</th><th className="pb-2 pr-3">Packets</th><th className="pb-2 pr-3">Size</th><th className="pb-2 pr-3">Created</th><th className="pb-2">Action</th></tr></thead><tbody>{history.map((item) => <tr key={item.capture_id} className="border-t border-white/10 text-white/70"><td className="max-w-60 truncate py-3 pr-3" title={item.file_name}>{item.file_name}</td><td className="py-3 pr-3"><span className={`rounded-full border px-2 py-1 text-[10px] ${statusTone(item.status)}`}>{item.status.replaceAll('_', ' ')}</span></td><td className="py-3 pr-3">{Number(item.packet_count).toLocaleString()}</td><td className="py-3 pr-3">{formatBytes(item.file_size_bytes)}</td><td className="py-3 pr-3 whitespace-nowrap">{formatTime(item.created_at)}</td><td className="py-3"><button type="button" onClick={() => { setSelectedId(item.capture_id); setPacketPage(1); }} className="rounded border border-cyan/30 px-2 py-1 text-xs text-cyan hover:bg-cyan/10">View</button></td></tr>)}</tbody></table></div>}
        </section>

        <p className="px-1 text-[11px] text-white/35">Software controls enforce passive file parsing only. Physical unidirectional isolation requires a hardware data diode or equivalent approved sensor boundary.</p>
      </main>
    </AppShell>
  );
}
