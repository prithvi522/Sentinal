import { useCallback, useEffect, useState } from 'react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { classifyApiFailure } from '../lib/apiFailure';
import { ROUTES } from '../lib/routes';

const detectors = [
  ['Feature 3 · DDoS', '/unidirectional/ddos/status', ROUTES.feature3],
  ['Feature 4 · Reconnaissance', '/unidirectional/recon/status', ROUTES.feature4],
  ['Feature 5 · Botnet C2', '/unidirectional/botnet/status', ROUTES.feature5],
  ['Feature 6 · DNS/DGA', '/unidirectional/dns/status', ROUTES.feature6],
  ['Feature 7 · Encrypted Traffic', '/unidirectional/encrypted/status', ROUTES.feature7],
  ['Feature 8 · Exfiltration', '/unidirectional/exfiltration/status', ROUTES.feature8],
];

export default function DetectionManagementHub() {
  const [status, setStatus] = useState({});
  const [operationsStatus, setOperationsStatus] = useState(null);
  const [operationsFailure, setOperationsFailure] = useState(null);
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    const [responses, operations] = await Promise.all([Promise.all(detectors.map(async ([label, endpoint, page]) => {
      try { const { data } = await api.get(endpoint); return { label, page, available: true, data }; }
      catch (error) { return { label, page, available: false, failure: classifyApiFailure(error) }; }
    })), api.get('/unidirectional/live/operations/status').then((response) => ({ data: response.data })).catch((error) => ({ failure: classifyApiFailure(error) }))]);
    setStatus(Object.fromEntries(responses.map((item) => [item.label, item])));
    setOperationsStatus(operations.data || null);
    setOperationsFailure(operations.failure || null);
    setLoading(false);
  }, []);
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 20000); return () => window.clearInterval(timer); }, [load]);

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">Administrator workspace · Features 3–8</p><h1 className="mt-2 font-display text-3xl text-amber-100">Detection Engine Management</h1><p className="mt-2 text-sm text-white/60">Readiness is loaded from each detector status endpoint. Open a feature page to inspect and save its existing administrator-controlled configuration.</p></header>
    {loading && <p role="status" className="text-sm text-white/50">Checking detector endpoints…</p>}
    <section className="rounded-2xl border border-cyan/20 bg-cyan/[.03] p-5" aria-label="Features 3 to 8 live configuration readiness">
      <div className="flex flex-wrap items-start justify-between gap-2"><div><h2 className="font-display text-xl text-cyan">LIVE_SENSOR Configuration Readiness</h2><p className="mt-1 text-xs text-white/50">Admin-only status from the live operations API. Configuration eligibility does not start capture or a worker.</p></div><span className="text-xs text-white/45">{operationsStatus ? 'API RESPONDING' : loading ? 'CHECKING' : operationsFailure?.state || 'STATUS UNAVAILABLE'}</span></div>
      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        {[3, 4, 5, 6, 7, 8].map((number) => {
          const component = operationsStatus?.components?.[`feature_${number}`];
          return <article key={number} className="rounded-xl border border-white/10 bg-black/20 p-3">
            <div className="flex items-start justify-between gap-2"><h3 className="text-sm font-semibold text-white/80">{component?.name || `Feature ${number}`}</h3><span className="text-[10px] font-semibold text-cyan">{component?.state || 'UNAVAILABLE'}</span></div>
            <div className="mt-2 grid gap-1 text-[11px] text-white/55 sm:grid-cols-2">
              <p>Configuration saved: {component?.configuration_saved == null ? 'Unavailable' : component.configuration_saved ? 'Yes' : 'No'}</p>
              <p>Configuration valid: {component?.configuration_valid == null ? 'Unavailable' : component.configuration_valid ? 'Yes' : 'No'}</p>
              <p>Configuration version: {component?.configuration_version ?? 'Unavailable'}</p>
              <p>Configuration updated (UTC): {component?.configuration_updated_at || 'Unavailable'}</p>
              <p>Configuration eligible: {component?.configuration_eligible_for_live_sensor == null ? 'Unavailable' : component.configuration_eligible_for_live_sensor ? 'Yes' : 'No'}</p>
              <p>LIVE_SENSOR eligible: {component?.live_sensor_eligible == null ? 'Unavailable' : component.live_sensor_eligible ? 'Yes' : 'No'}</p>
              <p>Worker: {component?.worker_status || 'Unavailable'} · {component?.worker_count ?? 'Unavailable'}</p>
              <p className="sm:col-span-2">Enabled detectors: {component?.enabled_detectors?.length ? component.enabled_detectors.join(', ') : component?.configuration_valid ? 'None enabled' : 'Unavailable'}</p>
              <p className="sm:col-span-2">Capture prerequisites: provider {component?.capture_prerequisites?.provider_available == null ? 'Unavailable' : component.capture_prerequisites.provider_available ? 'available' : 'unavailable'} · approved interface {component?.capture_prerequisites?.approved_interface_available == null ? 'Unavailable' : component.capture_prerequisites.approved_interface_available ? 'available' : 'unavailable'} · access {component?.capture_prerequisites?.permission_status || 'not verified'}</p>
              <p className="sm:col-span-2">Last processed live record: {component?.last_processed_live_record || 'Unavailable'}</p>
            </div>
            {component?.required_dependencies?.length > 0 && <p className="mt-2 text-[10px] leading-4 text-white/40">Dependencies: {component.required_dependencies.join(' · ')}</p>}
            {component?.eligibility_reason && <p className="mt-2 text-[10px] leading-4 text-amber-100/65">{component.eligibility_reason}</p>}
            {component?.reason && <p className="mt-1 text-[10px] leading-4 text-rose-100/70">{component.reason}</p>}
          </article>;
        })}
      </div>
      {!operationsStatus && operationsFailure && <p role="alert" className="mt-3 text-xs text-amber-100/70">{operationsFailure.message}</p>}
    </section>
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{detectors.map(([label, , page]) => { const item = status[label]; const state = item?.available ? item.data.readiness || item.data.configuration_state || item.data.state || item.data.status || 'AVAILABLE' : item?.failure?.state || (loading ? 'CHECKING' : 'STATUS_UNAVAILABLE'); return <DashboardPanel key={label} title={label} subtitle={item?.available ? `Configuration: ${item.data.configuration_state || item.data.configuration?.state || 'status returned'}` : item?.failure?.message || 'Waiting for the status endpoint.'}><p className="text-lg font-semibold text-amber-100">{String(state).toUpperCase()}</p>{item?.available && item.data.configuration_errors?.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-amber-100/70">{item.data.configuration_errors.map((error) => <li key={error}>{error}</li>)}</ul>}<div className="mt-4"><DashboardLink to={page} tone="amber">Open configuration and detector history</DashboardLink></div></DashboardPanel>; })}</div>
  </div></AppShell>;
}
