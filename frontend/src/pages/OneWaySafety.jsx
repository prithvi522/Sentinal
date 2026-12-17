import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Cable, CheckCircle2, CircleHelp, Download, FileCheck2, RefreshCw, ShieldCheck } from 'lucide-react';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';

const ROOT = '/unidirectional/safety';
const DISCLAIMER = 'Software-level verification is not independent proof of physical data-diode isolation or hardware certification.';
const emptyEvidence = {
  manufacturer: '', model: '', device_identifier: '', sender_topology: '', receiver_topology: '',
  approved_connection_path: '', vendor_documentation_reference: '', physical_inspection_status: 'NOT_PERFORMED',
  independent_validation_status: 'NOT_PERFORMED', authorized_verifier: '', verification_date: '',
  evidence_references: '', outstanding_risks: '', operator_attestation: false,
};

const fmtTime = (value) => value ? new Date(value).toLocaleString() : 'Unavailable';
const statusClass = (value) => ({
  PASS: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-200',
  VERIFIED_BY_AUTHORIZED_REVIEW: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-200',
  FAIL: 'border-rose-400/30 bg-rose-400/10 text-rose-200',
  SOFTWARE_SAFETY_FAILURE: 'border-rose-400/30 bg-rose-400/10 text-rose-200',
  INCONCLUSIVE: 'border-amber-300/30 bg-amber-300/10 text-amber-100',
  INSUFFICIENT_EVIDENCE: 'border-amber-300/30 bg-amber-300/10 text-amber-100',
  NOT_TESTED: 'border-white/15 bg-white/5 text-white/55',
  VERIFICATION_NOT_RUN: 'border-white/15 bg-white/5 text-white/55',
  PARTIALLY_VERIFIED: 'border-amber-300/30 bg-amber-300/10 text-amber-100',
  HARDWARE_VERIFICATION_PENDING: 'border-amber-300/30 bg-amber-300/10 text-amber-100',
})[value] || 'border-white/15 bg-white/5 text-white/55';

function Badge({ value }) {
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider ${statusClass(value)}`}>{value || 'NOT_TESTED'}</span>;
}

function Section({ id, title, subtitle, children }) {
  return <section id={id} className="rounded-2xl border border-white/10 bg-[#08101f]/90 p-5 shadow-xl shadow-black/10">
    <div className="mb-4">
      <h2 className="text-sm font-bold uppercase tracking-[0.16em] text-white/85">{title}</h2>
      {subtitle && <p className="mt-1 text-xs leading-5 text-white/45">{subtitle}</p>}
    </div>
    {children}
  </section>;
}

function DetailList({ items }) {
  if (!items?.length) return <p className="text-xs text-white/45">No source references were recorded for this check.</p>;
  return <ul className="space-y-2">{items.map((item, index) => <li key={`${index}-${typeof item === 'string' ? item : item?.source_reference || 'evidence'}`} className="break-words rounded-lg bg-black/20 p-2 text-xs text-white/65">
    {typeof item === 'string' ? item : <>
      <div className="font-semibold text-cyan">{item.source_reference || item.api || item.classification || 'Evidence'}</div>
      {item.api && <div className="mt-0.5">API: {item.api} · {item.classification}</div>}
      {item.explanation && <div className="mt-1 text-white/50">{item.explanation}</div>}
      {item.observed_findings && <pre className="mt-1 whitespace-pre-wrap">{JSON.stringify(item.observed_findings, null, 2)}</pre>}
    </>}
  </li>)}</ul>;
}

function Metric({ label, value, detail }) {
  return <div className="rounded-xl border border-white/10 bg-black/20 p-4">
    <p className="text-[10px] uppercase tracking-[0.16em] text-white/40">{label}</p>
    <p className="mt-2 text-xl font-semibold text-cyan">{value ?? 'Unavailable'}</p>
    {detail && <p className="mt-1 text-xs text-white/40">{detail}</p>}
  </div>;
}

function getError(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => `${item.loc?.slice(-1)[0] || 'field'}: ${item.msg}`).join(' · ');
  return typeof detail === 'string' ? detail : error?.message || 'Request failed';
}

export default function OneWaySafety() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [overview, setOverview] = useState(null);
  const [history, setHistory] = useState([]);
  const [inventory, setInventory] = useState([]);
  const [hardware, setHardware] = useState(null);
  const [reason, setReason] = useState('Routine authorized one-way safety verification');
  const [finalizeReason, setFinalizeReason] = useState('Reviewed software verification evidence and limitations.');
  const [evidenceForm, setEvidenceForm] = useState(emptyEvidence);
  const [reviewForms, setReviewForms] = useState({});
  const [expanded, setExpanded] = useState('SOURCE.ACTIVE_CONNECTIONS');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const results = await Promise.allSettled([
      api.get(`${ROOT}/overview`), api.get(`${ROOT}/runs?limit=50&offset=0`),
      api.get(`${ROOT}/inventory`), api.get(`${ROOT}/hardware`),
    ]);
    if (results[0].status === 'fulfilled') setOverview(results[0].value.data);
    if (results[1].status === 'fulfilled') setHistory(results[1].value.data.items || []);
    if (results[2].status === 'fulfilled') setInventory(results[2].value.data.components || []);
    if (results[3].status === 'fulfilled') setHardware(results[3].value.data);
    const failed = results.find((item) => item.status === 'rejected');
    if (failed) setNotice(getError(failed.reason));
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const report = overview?.latest_run;
  const checks = report?.checks || [];
  const componentMatrix = report?.component_matrix || inventory;
  const checkMap = useMemo(() => Object.fromEntries(checks.map((item) => [item.check_id, item])), [checks]);
  const summary = report?.summary || { total_checks: 0, passed_checks: 0, failed_checks: 0, untested_checks: 0, inconclusive_checks: 0, unclassified_components: 0 };
  const runtime = overview?.current_configuration || {};
  const external = runtime.external_integrations || {};
  const sourceScan = report?.source_scan;
  const latestFinalized = Boolean(report?.finalization?.finalized);

  async function runVerification(event) {
    event.preventDefault();
    setBusy(true); setNotice('');
    try {
      await api.post(`${ROOT}/verify`, { reason });
      setNotice('Read-only verification completed and saved. See the assessment and check evidence below.');
      await load();
    } catch (error) { setNotice(getError(error)); }
    finally { setBusy(false); }
  }

  async function exportReport(format) {
    if (!report?.run_id) return;
    setBusy(true); setNotice('');
    try {
      const { data } = await api.get(`${ROOT}/runs/${report.run_id}/export/${format}`, { responseType: 'blob' });
      const url = URL.createObjectURL(data);
      const anchor = document.createElement('a');
      anchor.href = url; anchor.download = `sih-one-way-safety-${report.run_id}.${format}`; anchor.click();
      URL.revokeObjectURL(url);
      setNotice(`${format.toUpperCase()} report exported.`);
    } catch (error) { setNotice(getError(error)); }
    finally { setBusy(false); }
  }

  async function finalizeReport(event) {
    event.preventDefault();
    if (!report?.run_id) return;
    setBusy(true); setNotice('');
    try {
      await api.post(`${ROOT}/runs/${report.run_id}/finalize`, { reason: finalizeReason });
      setNotice('Report finalized with its stored digest. Hardware status remains separate.');
      await load();
    } catch (error) { setNotice(getError(error)); }
    finally { setBusy(false); }
  }

  async function submitEvidence(event) {
    event.preventDefault();
    setBusy(true); setNotice('');
    try {
      const payload = {
        ...evidenceForm,
        manufacturer: evidenceForm.manufacturer.trim() || null,
        model: evidenceForm.model.trim() || null,
        device_identifier: evidenceForm.device_identifier.trim() || null,
        sender_topology: evidenceForm.sender_topology.trim() || null,
        receiver_topology: evidenceForm.receiver_topology.trim() || null,
        approved_connection_path: evidenceForm.approved_connection_path.trim() || null,
        vendor_documentation_reference: evidenceForm.vendor_documentation_reference.trim() || null,
        authorized_verifier: evidenceForm.authorized_verifier.trim() || null,
        verification_date: evidenceForm.verification_date ? new Date(evidenceForm.verification_date).toISOString() : null,
        evidence_references: evidenceForm.evidence_references.split('\n').map((item) => item.trim()).filter(Boolean),
        outstanding_risks: evidenceForm.outstanding_risks.trim() || null,
      };
      await api.post(`${ROOT}/hardware/evidence`, payload);
      setEvidenceForm(emptyEvidence);
      setNotice('Hardware evidence recorded as EVIDENCE_SUBMITTED. This is not a verification result.');
      await load();
    } catch (error) { setNotice(getError(error)); }
    finally { setBusy(false); }
  }

  async function reviewEvidence(evidenceId) {
    const form = reviewForms[evidenceId] || {};
    if (!form.reason || form.reason.trim().length < 10) {
      setNotice('Hardware review reason must contain at least 10 characters.'); return;
    }
    setBusy(true); setNotice('');
    try {
      await api.post(`${ROOT}/hardware/evidence/${evidenceId}/review`, { status: form.status || 'UNDER_REVIEW', reason: form.reason });
      setNotice('Hardware review action was recorded.');
      await load();
    } catch (error) { setNotice(getError(error)); }
    finally { setBusy(false); }
  }

  function renderCheck(checkId) {
    const check = checkMap[checkId];
    if (!check) return <Badge value="NOT_TESTED" />;
    const isOpen = expanded === checkId;
    return <div className="rounded-xl border border-white/10 bg-black/20">
      <button className="flex w-full items-center justify-between gap-3 p-3 text-left" onClick={() => setExpanded(isOpen ? '' : checkId)}>
        <span className="min-w-0"><span className="block text-xs font-semibold text-white/80">{check.description}</span><span className="mt-1 block text-[10px] text-white/40">{check.check_id} · {check.category}</span></span>
        <Badge value={check.result} />
      </button>
      {isOpen && <div className="space-y-3 border-t border-white/10 p-3">
        <p className="text-xs leading-5 text-white/60">Method: {check.verification_method}</p>
        <DetailList items={check.observed_findings?.length ? check.observed_findings : check.evidence_references} />
        {check.known_limitations?.length > 0 && <div className="rounded-lg border border-amber-300/20 bg-amber-300/5 p-3 text-xs text-amber-100/75"><b>Limitations</b><ul className="mt-1 list-disc space-y-1 pl-4">{check.known_limitations.map((item) => <li key={item}>{item}</li>)}</ul></div>}
      </div>}
    </div>;
  }

  const captureConfig = runtime.capture_provider || {};
  const protectedConfig = runtime.protected_network_configuration || {};
  const currentHardware = hardware?.current || overview?.hardware_assessment || { status: 'NOT_VERIFIED' };

  return <AppShell>
    <main className="mx-auto max-w-[1600px] space-y-5 p-4 pb-12 text-white md:p-7">
      <header className="flex flex-col justify-between gap-4 rounded-2xl border border-cyan/20 bg-gradient-to-br from-cyan/10 via-[#08101f] to-[#08101f] p-6 md:flex-row md:items-center">
        <div>
          <div className="flex items-center gap-3"><Cable className="h-7 w-7 text-cyan" /><p className="text-[10px] uppercase tracking-[0.22em] text-cyan/80">SIH26145 · Feature 13</p></div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight md:text-3xl">One-Way Safety Verification</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-white/55">Evidence-backed software review of passive capture, offline processing, outbound integrations and the boundary between monitoring and management.</p>
        </div>
        <div className="flex flex-wrap items-center gap-3"><Badge value={overview?.verification_state || 'NOT_TESTED'} /><Badge value={overview?.software_assessment || 'NOT_TESTED'} />
          <button onClick={load} disabled={loading || busy} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-xs text-white/75 hover:bg-white/5 disabled:opacity-50"><RefreshCw size={14} />Refresh</button>
        </div>
      </header>

      {notice && <div className="flex items-start gap-2 rounded-xl border border-cyan/20 bg-cyan/5 p-3 text-sm text-cyan/90"><CircleHelp size={16} className="mt-0.5 shrink-0" />{notice}</div>}
      <div className="rounded-xl border border-amber-300/25 bg-amber-300/5 p-4 text-xs leading-5 text-amber-100/80"><AlertTriangle size={15} className="mr-2 inline" />{DISCLAIMER} This page does not perform active scans, send test traffic, modify host networking, or start verification automatically.</div>

      <Section id="safety-overview" title="1. Safety Overview" subtitle="Counts come from the latest persisted verification run. With no run, every check remains untested.">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <Metric label="Assessment" value={overview?.software_assessment || 'VERIFICATION_NOT_RUN'} />
          <Metric label="Total checks" value={report ? summary.total_checks : '—'} />
          <Metric label="Passed" value={report ? summary.passed_checks : '—'} />
          <Metric label="Failed" value={report ? summary.failed_checks : '—'} />
          <Metric label="Untested / inconclusive" value={report ? `${summary.untested_checks} / ${summary.inconclusive_checks}` : '—'} />
          <Metric label="Unclassified boundaries" value={report ? summary.unclassified_components : '—'} />
        </div>
        {!report && <p className="mt-4 rounded-lg border border-white/10 p-3 text-xs text-white/55">VERIFICATION_NOT_RUN — an administrator must explicitly run the read-only checks.</p>}
        {isAdmin && <form onSubmit={runVerification} className="mt-4 flex flex-col gap-3 md:flex-row">
          <input value={reason} onChange={(event) => setReason(event.target.value)} minLength={3} maxLength={500} required aria-label="Verification reason" className="min-w-0 flex-1 rounded-lg border border-white/15 bg-black/30 px-3 py-2 text-sm outline-none focus:border-cyan/60" />
          <button disabled={busy || !reason.trim()} className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan px-4 py-2 text-sm font-bold text-[#04101c] disabled:opacity-50"><ShieldCheck size={16} />Run read-only verification</button>
        </form>}
      </Section>

      <Section id="trust-boundaries" title="2. Architecture and Trust Boundaries" subtitle="Component roles are based on inspected source paths. Deployment routing and physical topology are outside this application snapshot.">
        <div className="grid gap-3 lg:grid-cols-2">{(overview?.boundaries || []).map((boundary) => <article key={boundary.id} className="rounded-xl border border-white/10 bg-black/20 p-4">
          <div className="flex items-center justify-between gap-3"><h3 className="text-xs font-bold text-cyan">{boundary.classification}</h3><span className="text-[10px] text-white/40">{boundary.components}</span></div>
          <p className="mt-2 text-xs leading-5 text-white/60">{boundary.description}</p>
        </article>)}</div>
      </Section>

      <div className="grid gap-5 xl:grid-cols-2">
        <Section id="outbound-audit" title="3. Outbound Communication Audit" subtitle="Static references are classified by role; configured third-party services remain a separate trust decision.">
          <div className="space-y-3">{renderCheck('SOURCE.ACTIVE_CONNECTIONS')}
            <div className="grid gap-2 sm:grid-cols-2">{Object.entries(external).map(([name, configured]) => <div key={name} className="flex items-center justify-between rounded-lg border border-white/10 px-3 py-2 text-xs"><span className="text-white/65">{name}</span><Badge value={configured ? 'CONFIGURED' : 'UNCONFIGURED'} /></div>)}</div>
            <p className="text-xs leading-5 text-amber-100/65">Legacy reputation enrichment can submit observed indicators when enabled. No provider request is made by this page. The SIH Feature 10 local IOC path is identified separately in the component boundary notes.</p>
          </div>
        </Section>

        <Section id="packet-audit" title="4. Packet Transmission Audit" subtitle="A no-match result is limited to scanned Python application source and is not proof of physical receive-only behavior.">
          <div className="space-y-3">{renderCheck('SOURCE.PACKET_TRANSMISSION')}{renderCheck('SOURCE.STATIC_SCAN')}
            <div className="rounded-lg border border-white/10 bg-black/20 p-3 text-xs text-white/50">Scanner: {sourceScan?.scanner_version || 'Not run'} · Files scanned: {sourceScan?.files_scanned ?? '—'} · Parse errors: {sourceScan?.parse_errors?.length ?? '—'}</div>
          </div>
        </Section>

        <Section id="configuration-audit" title="5. Configuration Verification" subtitle="Sensitive values are not included in the report. The checks inspect configuration only; they do not change it.">
          <div className="mb-3 grid gap-3 sm:grid-cols-2">{[
            ['Capture provider', captureConfig.provider_name || 'Unavailable', captureConfig.available === true ? 'AVAILABLE' : captureConfig.available === false ? 'UNAVAILABLE' : 'NOT_TESTED'],
            ['Approved interfaces', captureConfig.approved_interfaces?.length ? captureConfig.approved_interfaces.join(', ') : 'None configured', captureConfig.allowlist_configured ? 'CONFIGURED' : 'UNCONFIGURED'],
            ['Capture permissions', captureConfig.permission_status || 'Unavailable', captureConfig.permission_status === 'CAPTURE_ACCESS_VERIFIED' ? 'PASS' : captureConfig.permission_status === 'CAPTURE_ACCESS_DENIED' ? 'INCONCLUSIVE' : 'NOT_TESTED'],
            ['Protected networks', `${protectedConfig.network_count ?? '—'} (${protectedConfig.ipv4_network_count ?? 0} IPv4 / ${protectedConfig.ipv6_network_count ?? 0} IPv6)`, protectedConfig.state || 'NOT_TESTED'],
            ['Management listener declarations', `${runtime.management_listeners?.published_ports?.length ?? 0} published ports`, runtime.management_listeners?.actual_reachability || 'NOT_TESTED'],
          ].map(([label, value, state]) => <div key={label} className="rounded-lg border border-white/10 bg-black/20 p-3"><div className="flex items-center justify-between gap-2"><span className="text-xs text-white/55">{label}</span><Badge value={state} /></div><p className="mt-2 break-words text-sm font-semibold text-white/80">{value}</p></div>)}</div>
          <p className="mb-3 text-xs text-white/45">Provider reason: {captureConfig.provider_reason || 'None reported'} · Allow-list reason: {captureConfig.configuration_reason || 'None'} · Capture error: {captureConfig.capture_error?.present ? `${captureConfig.capture_error.category} (details redacted)` : 'None reported'} · Last packet: {fmtTime(captureConfig.last_received_packet_timestamp)}</p>
          <div className="space-y-3">{renderCheck('CONFIG.CAPTURE_PROVIDER')}{renderCheck('CONFIG.CAPTURE_ALLOWLIST')}{renderCheck('CONFIG.CAPTURE_PERMISSIONS')}{renderCheck('CONFIG.PROTECTED_NETWORKS')}{renderCheck('CONFIG.EXTERNAL_INTEGRATIONS')}{renderCheck('CONFIG.MANAGEMENT_LISTENERS')}</div>
        </Section>

        <Section id="replay-ingestion" title="6. Replay and Ingestion Safety" subtitle="Offline PCAP processing is not live sensor capture. The verification run reads state and never starts replay.">
          <div className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Metric label="Live capture" value={runtime.capture?.status || 'Unavailable'} detail={runtime.capture?.active ? 'Active' : 'Inactive'} />
            <Metric label="PCAP ingestion" value={runtime.ingestion?.active === true ? 'ACTIVE' : runtime.ingestion?.active === false ? 'INACTIVE' : 'Unavailable'} />
            <Metric label="Offline replay" value={runtime.replay?.active === true ? 'ACTIVE' : runtime.replay?.active === false ? 'INACTIVE' : 'Unavailable'} />
            <Metric label="Active workers" value={runtime.worker_snapshot_complete === true ? runtime.active_worker_count : 'Incomplete'} detail={runtime.worker_snapshot_complete === true ? `Capture: ${runtime.capture?.active_worker_count ?? 0}` : 'Worker status could not be fully read'} />
          </div>
          <div className="space-y-3">{renderCheck('RUNTIME.REPLAY_INGESTION')}{renderCheck('RUNTIME.WORKERS')}
            {report && <p className="text-xs text-white/45">Last received packet: {fmtTime(runtime.capture?.last_received_packet_timestamp)} · Last run: {fmtTime(report.created_at)}</p>}
          </div>
        </Section>
      </div>

      <Section id="component-verification" title="7. Component-Level Verification" subtitle="Every Feature 1–12 has a static source result and a separate controlled-execution status. NOT_TESTED is explicit until an intercepted execution suite is run.">
        <div className="overflow-x-auto"><table className="w-full min-w-[850px] border-collapse text-left text-xs"><thead><tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-white/40"><th className="p-3">Feature</th><th className="p-3">Trust plane</th><th className="p-3">Source check</th><th className="p-3">Controlled execution</th><th className="p-3">Source references</th></tr></thead>
          <tbody>{componentMatrix.map((component) => <tr key={component.id} className="border-b border-white/5"><td className="p-3 font-semibold text-white/75">{component.id} · {component.name}</td><td className="p-3 text-white/45">{component.plane}</td><td className="p-3"><button onClick={() => setExpanded(`SOURCE.${component.id}`)}><Badge value={component.static_result || checkMap[`SOURCE.${component.id}`]?.result || 'NOT_TESTED'} /></button></td><td className="p-3"><button onClick={() => setExpanded(`DYNAMIC.${component.id}`)}><Badge value={checkMap[`DYNAMIC.${component.id}`]?.result || 'NOT_TESTED'} /></button></td><td className="p-3"><button className="text-cyan hover:underline" onClick={() => setExpanded(`SOURCE.${component.id}`)}>{component.files?.length || 0} reviewed files</button></td></tr>)}</tbody></table></div>
        {expanded.startsWith('SOURCE.FEATURE') || expanded.startsWith('DYNAMIC.FEATURE') ? <div className="mt-4">{renderCheck(expanded)}</div> : null}
      </Section>

      <Section id="hardware-verification" title="8. Hardware Data-Diode Verification" subtitle="Operator attestation and submitted references are not physical inspection. A different administrator must review complete evidence before the workflow can record an authorized review result.">
        <div className="mb-4 flex flex-wrap items-center gap-3 rounded-xl border border-amber-300/20 bg-amber-300/5 p-4"><Cable className="text-amber-200" size={18} /><div className="flex-1"><p className="text-xs font-bold text-white/80">Current hardware state</p><p className="mt-1 text-xs text-white/50">{currentHardware.reason || 'Physical one-way isolation has not been independently established.'}</p></div><Badge value={currentHardware.status || 'NOT_VERIFIED'} /></div>
        {renderCheck('HARDWARE.DATA_DIODE')}
        {isAdmin && <form onSubmit={submitEvidence} className="mt-4 space-y-3 rounded-xl border border-white/10 bg-black/20 p-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan">Submit hardware evidence for review</h3>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{[
            ['manufacturer', 'Manufacturer'], ['model', 'Model'], ['device_identifier', 'Hardware device identifier'],
            ['vendor_documentation_reference', 'Vendor document reference'], ['authorized_verifier', 'Authorized verifier'], ['verification_date', 'Inspection / validation date'],
          ].map(([key, label]) => <label key={key} className="text-[10px] text-white/50">{label}<input type={key === 'verification_date' ? 'date' : 'text'} value={evidenceForm[key]} onChange={(event) => setEvidenceForm({ ...evidenceForm, [key]: event.target.value })} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] px-3 py-2 text-xs text-white/80" /></label>)}
            <label className="text-[10px] text-white/50">Physical inspection status<select value={evidenceForm.physical_inspection_status} onChange={(event) => setEvidenceForm({ ...evidenceForm, physical_inspection_status: event.target.value })} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] px-3 py-2 text-xs"><option>NOT_PERFORMED</option><option>PASS</option><option>FAIL</option><option>UNKNOWN</option></select></label>
            <label className="text-[10px] text-white/50">Independent hardware validation status<select value={evidenceForm.independent_validation_status} onChange={(event) => setEvidenceForm({ ...evidenceForm, independent_validation_status: event.target.value })} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] px-3 py-2 text-xs"><option>NOT_PERFORMED</option><option>PASS</option><option>FAIL</option><option>UNKNOWN</option></select></label>
          </div>
          <label className="block text-[10px] text-white/50">Sender-side topology<textarea value={evidenceForm.sender_topology} onChange={(event) => setEvidenceForm({ ...evidenceForm, sender_topology: event.target.value })} rows={2} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] p-3 text-xs" /></label>
          <label className="block text-[10px] text-white/50">Receiver-side topology<textarea value={evidenceForm.receiver_topology} onChange={(event) => setEvidenceForm({ ...evidenceForm, receiver_topology: event.target.value })} rows={2} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] p-3 text-xs" /></label>
          <label className="block text-[10px] text-white/50">Approved physical connection path<textarea value={evidenceForm.approved_connection_path} onChange={(event) => setEvidenceForm({ ...evidenceForm, approved_connection_path: event.target.value })} rows={2} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] p-3 text-xs" /></label>
          <label className="block text-[10px] text-white/50">Evidence references (one reference per line; do not paste secrets)<textarea value={evidenceForm.evidence_references} onChange={(event) => setEvidenceForm({ ...evidenceForm, evidence_references: event.target.value })} rows={3} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] p-3 text-xs" /></label>
          <label className="block text-[10px] text-white/50">Outstanding hardware risks<textarea value={evidenceForm.outstanding_risks} onChange={(event) => setEvidenceForm({ ...evidenceForm, outstanding_risks: event.target.value })} rows={2} className="mt-1 w-full rounded-lg border border-white/10 bg-[#040814] p-3 text-xs" /></label>
          <label className="flex items-center gap-2 text-xs text-white/70"><input type="checkbox" checked={evidenceForm.operator_attestation} onChange={(event) => setEvidenceForm({ ...evidenceForm, operator_attestation: event.target.checked })} />I attest that the submitted fields reflect operator-provided evidence; this does not constitute independent validation.</label>
          <button disabled={busy} className="rounded-lg border border-cyan/30 px-4 py-2 text-xs font-bold text-cyan disabled:opacity-50">Record evidence submission</button>
        </form>}
        <div className="mt-4 space-y-3">{(hardware?.history || []).map((item) => <article key={item.evidence_id} className="rounded-xl border border-white/10 bg-black/20 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2"><div className="text-xs text-white/70">{item.manufacturer || 'Manufacturer not recorded'} · {item.model || 'Model not recorded'} · {item.evidence_id}</div><Badge value={item.status} /></div>
          <p className="mt-1 text-[10px] text-white/40">Submitted {fmtTime(item.submitted_at)} · Physical inspection {item.physical_inspection_status} · Independent validation {item.independent_validation_status} · {item.evidence_reference_count} references</p>
          {isAdmin && item.status !== 'VERIFIED_BY_AUTHORIZED_REVIEW' && <div className="mt-3 flex flex-col gap-2 md:flex-row"><select aria-label={`Review status ${item.evidence_id}`} value={reviewForms[item.evidence_id]?.status || 'UNDER_REVIEW'} onChange={(event) => setReviewForms({ ...reviewForms, [item.evidence_id]: { ...reviewForms[item.evidence_id], status: event.target.value } })} className="rounded-lg border border-white/10 bg-[#040814] px-3 py-2 text-xs"><option>UNDER_REVIEW</option><option>VERIFIED_BY_AUTHORIZED_REVIEW</option><option>FAILED</option><option>INCONCLUSIVE</option></select><input aria-label={`Review reason ${item.evidence_id}`} value={reviewForms[item.evidence_id]?.reason || ''} onChange={(event) => setReviewForms({ ...reviewForms, [item.evidence_id]: { ...reviewForms[item.evidence_id], reason: event.target.value } })} placeholder="Review reason (10+ characters)" className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#040814] px-3 py-2 text-xs" /><button onClick={() => reviewEvidence(item.evidence_id)} disabled={busy} className="rounded-lg border border-white/15 px-3 py-2 text-xs hover:bg-white/5 disabled:opacity-50">Record review</button></div>}
          {item.review_reason && <p className="mt-2 text-xs text-white/50">Review: {item.review_reason} · {item.reviewer || 'Reviewer unavailable'}</p>}
        </article>)}</div>
      </Section>

      <Section id="verification-history" title="9. Verification History" subtitle="Runs are retained as immutable snapshots. Finalization seals the report digest and adds an audit event; it does not certify hardware.">
        {history.length === 0 ? <p className="text-xs text-white/45">No verification history is stored.</p> : <div className="space-y-2">{history.map((item) => <button key={item.run_id} onClick={async () => { setBusy(true); try { const { data } = await api.get(`${ROOT}/runs/${item.run_id}`); setOverview((previous) => ({ ...previous, verification_state: 'AVAILABLE', software_assessment: data.software_assessment, latest_run: data })); } catch (error) { setNotice(getError(error)); } finally { setBusy(false); } }} className="flex w-full flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/20 p-3 text-left hover:border-cyan/20"><span><span className="block text-xs font-semibold text-white/75">{item.run_id}</span><span className="mt-1 block text-[10px] text-white/40">{fmtTime(item.created_at)} · {item.requested_by || 'Administrator'} · {item.summary?.total_checks ?? '—'} checks</span></span><span className="flex gap-2"><Badge value={item.integrity?.stored_digest_matches === false ? 'FAIL' : item.software_assessment} /><Badge value={item.hardware_status} /></span></button>)}</div>}
      </Section>

      <Section id="final-report" title="10. Final Safety Report" subtitle="The assessment is derived from required individual checks. Untested or inconclusive checks prevent an overall software PASS.">
        {!report ? <p className="text-sm text-white/55">VERIFICATION_NOT_RUN</p> : <>
          <div className="flex flex-wrap items-center gap-3"><Badge value={report.software_assessment} /><Badge value={report.hardware_status} /><span className="text-xs text-white/45">Run {report.run_id} · {fmtTime(report.created_at)} · revision {report.application_revision || 'Unavailable'}</span></div>
          <p className="mt-3 text-xs text-white/60">{report.required_disclaimer}</p>
          <div className="mt-4 grid gap-2">{checks.map((item) => <div key={item.check_id}>{renderCheck(item.check_id)}</div>)}</div>
          <div className="mt-4 flex flex-wrap gap-2">{['json', 'csv', 'pdf'].map((format) => <button key={format} onClick={() => exportReport(format)} disabled={busy} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-xs text-white/75 hover:bg-white/5 disabled:opacity-50"><Download size={14} />{format.toUpperCase()}</button>)}</div>
          {isAdmin && !latestFinalized && <form onSubmit={finalizeReport} className="mt-4 flex flex-col gap-2 md:flex-row"><input value={finalizeReason} onChange={(event) => setFinalizeReason(event.target.value)} minLength={10} required aria-label="Report finalization reason" className="min-w-0 flex-1 rounded-lg border border-white/15 bg-black/30 px-3 py-2 text-xs" /><button disabled={busy || report.software_assessment === 'SOFTWARE_SAFETY_FAILURE'} className="inline-flex items-center justify-center gap-2 rounded-lg border border-cyan/30 px-4 py-2 text-xs font-bold text-cyan disabled:opacity-40"><FileCheck2 size={14} />Finalize report</button></form>}
          {latestFinalized && <p className="mt-3 flex items-center gap-2 text-xs text-emerald-200/70"><CheckCircle2 size={14} />Finalized by {report.finalization?.finalized_by || 'authorized administrator'} at {fmtTime(report.finalization?.finalized_at)}. Digest validity: {String(report.finalization?.finalized_digest_matches)}.</p>}
        </>}
      </Section>
    </main>
  </AppShell>;
}
