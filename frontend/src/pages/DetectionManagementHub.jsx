import { useCallback, useEffect, useState } from 'react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';
import { classifyApiFailure } from '../lib/apiFailure';
import { ROUTES } from '../lib/routes';
import { useAuth } from '../context/AuthContext';

const detectors = [
  ['Feature 3 · DDoS', '/unidirectional/ddos/status', '/unidirectional/ddos/configuration', ROUTES.feature3],
  ['Feature 4 · Reconnaissance', '/unidirectional/recon/status', '/unidirectional/recon/configuration', ROUTES.feature4],
  ['Feature 5 · Botnet C2', '/unidirectional/botnet/status', '/unidirectional/botnet/configuration', ROUTES.feature5],
  ['Feature 6 · DNS/DGA', '/unidirectional/dns/status', '/unidirectional/dns/configuration', ROUTES.feature6],
  ['Feature 7 · Encrypted Traffic', '/unidirectional/encrypted/status', '/unidirectional/encrypted/configuration', ROUTES.feature7],
  ['Feature 8 · Exfiltration', '/unidirectional/exfiltration/status', '/unidirectional/exfiltration/configuration', ROUTES.feature8],
];

export default function DetectionManagementHub() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState({});
  const [operationsStatus, setOperationsStatus] = useState(null);
  const [operationsFailure, setOperationsFailure] = useState(null);
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    const [responses, operations] = await Promise.all([
      Promise.all(detectors.map(async ([label, statusEndpoint, configEndpoint, page]) => {
        const [statusResponse, configResponse] = await Promise.allSettled([
          api.get(statusEndpoint),
          api.get(configEndpoint),
        ]);
        return {
          label,
          page,
          status: statusResponse.status === 'fulfilled' ? statusResponse.value.data : null,
          statusFailure: statusResponse.status === 'rejected' ? classifyApiFailure(statusResponse.reason) : null,
          configuration: configResponse.status === 'fulfilled' ? configResponse.value.data : null,
          configurationFailure: configResponse.status === 'rejected' ? classifyApiFailure(configResponse.reason) : null,
        };
      })),
      isAdmin
        ? api.get('/unidirectional/live/operations/status').then((response) => ({ data: response.data })).catch((error) => ({ failure: classifyApiFailure(error) }))
        : Promise.resolve({ data: null }),
    ]);
    setStatus(Object.fromEntries(responses.map((item) => [item.label, item])));
    setOperationsStatus(operations.data || null);
    setOperationsFailure(operations.failure || null);
    setLoading(false);
  }, [isAdmin]);
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 20000); return () => window.clearInterval(timer); }, [load]);

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">{isAdmin ? 'Administrator workspace' : 'Read-only Analyst workspace'} · Features 3–8</p><h1 className="mt-2 font-display text-3xl text-amber-100">Detection Engine Management</h1><p className="mt-2 text-sm text-white/60">{isAdmin ? 'Review saved settings and runtime readiness. Open a feature page to edit its existing administrator-controlled configuration.' : 'Review saved detector settings, configuration versions, validation state, and readiness. Analysts cannot change detector configuration.'}</p></header>
    {loading && <p role="status" className="text-sm text-white/50">Checking detector endpoints…</p>}
    {isAdmin && <section className="rounded-2xl border border-cyan/20 bg-cyan/[.03] p-5" aria-label="Features 3 to 8 live configuration readiness">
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
    </section>}
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{detectors.map(([label, , , page]) => {
      const item = status[label];
      const configuration = item?.configuration;
      const state = configuration?.readiness_state || item?.status?.readiness_state || item?.status?.configuration_state || configuration?.configuration_state || configuration?.state || item?.status?.status || item?.statusFailure?.state || (loading ? 'CHECKING' : 'UNAVAILABLE');
      const failures = configuration?.errors || item?.status?.configuration_errors || [];
      return <DashboardPanel key={label} title={label} subtitle={item?.statusFailure?.message || item?.configurationFailure?.message || configuration?.configuration_reason || 'Configuration and readiness status'}>
        <p className="text-lg font-semibold text-amber-100">{String(state).replaceAll('_', ' ')}</p>
        <div className="mt-2 grid gap-1 text-xs text-white/55">
          <p>Configuration saved: {configuration?.configuration_saved == null ? 'Unavailable' : configuration.configuration_saved ? 'Yes' : 'No'}</p>
          <p>Configuration valid: {configuration?.configuration_valid == null ? 'Unavailable' : configuration.configuration_valid ? 'Yes' : 'No'}</p>
          <p>Configuration version: {configuration?.configuration_version ?? configuration?.version ?? 'Unavailable'}</p>
          <p>Last updated: {configuration?.configuration_updated_at || item?.status?.configuration_updated_at || 'Unavailable'}</p>
          <p>Runtime readiness: {configuration?.readiness_state || item?.status?.readiness_state || 'Unavailable'}</p>
        </div>
        {failures.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-amber-100/70">{failures.map((error) => <li key={error}>{error}</li>)}</ul>}
        {!configuration && item?.configurationFailure && <p role="alert" className="mt-2 text-xs text-amber-100/70">{item.configurationFailure.message}</p>}
        {configuration?.configuration && <details className="mt-3 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">View saved configuration</summary><pre className="mt-2 max-h-60 overflow-auto whitespace-pre-wrap break-all text-[10px] text-white/55">{JSON.stringify(configuration.configuration, null, 2)}</pre></details>}
        {item?.status?.protected_network_configuration && <p className="mt-2 text-[10px] text-white/45">Protected-network classification: {item.status.protected_network_configuration.direction_classification_status || (item.status.protected_network_configuration.classification_available ? 'available' : 'unavailable')}</p>}
        <div className="mt-4"><DashboardLink to={page} tone="amber">{isAdmin ? 'Open configuration editor' : 'Open detector and history'}</DashboardLink></div>
      </DashboardPanel>;
    })}</div>
  </div></AppShell>;
}
