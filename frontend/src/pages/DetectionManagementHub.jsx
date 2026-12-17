import { useCallback, useEffect, useState } from 'react';
import AppShell from '../components/AppShell';
import { DashboardLink, DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';

const detectors = [
  ['Feature 3 · DDoS', '/unidirectional/ddos/status', '/unidirectional-defense/ddos-detection'],
  ['Feature 4 · Reconnaissance', '/unidirectional/recon/status', '/unidirectional-defense/recon-detection'],
  ['Feature 5 · Botnet C2', '/unidirectional/botnet/status', '/unidirectional-defense/botnet-detection'],
  ['Feature 6 · DNS/DGA', '/unidirectional/dns/status', '/unidirectional-defense/dns-detection'],
  ['Feature 7 · Encrypted Traffic', '/unidirectional/encrypted/status', '/unidirectional-defense/encrypted-traffic'],
  ['Feature 8 · Exfiltration', '/unidirectional/exfiltration/status', '/unidirectional-defense/exfiltration-detection'],
];

export default function DetectionManagementHub() {
  const [status, setStatus] = useState({});
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    const responses = await Promise.all(detectors.map(async ([label, endpoint, page]) => {
      try { const { data } = await api.get(endpoint); return { label, page, available: true, data }; }
      catch (error) { return { label, page, available: false, error: error?.response?.status || 'UNAVAILABLE' }; }
    }));
    setStatus(Object.fromEntries(responses.map((item) => [item.label, item])));
    setLoading(false);
  }, []);
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 20000); return () => window.clearInterval(timer); }, [load]);

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">Administrator workspace · Features 3–8</p><h1 className="mt-2 font-display text-3xl text-amber-100">Detection Engine Management</h1><p className="mt-2 text-sm text-white/60">Readiness is loaded from each detector status endpoint. Open a feature page to inspect and save its existing administrator-controlled configuration.</p></header>
    {loading && <p role="status" className="text-sm text-white/50">Checking detector endpoints…</p>}
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{detectors.map(([label, , page]) => { const item = status[label]; const state = item?.available ? item.data.readiness || item.data.configuration_state || item.data.state || item.data.status || 'AVAILABLE' : 'UNAVAILABLE'; return <DashboardPanel key={label} title={label} subtitle={item?.available ? `Configuration: ${item.data.configuration_state || item.data.configuration?.state || 'status returned'}` : 'Status endpoint did not respond.'}><p className="text-lg font-semibold text-amber-100">{String(state).toUpperCase()}</p>{item?.available && item.data.configuration_errors?.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-amber-100/70">{item.data.configuration_errors.map((error) => <li key={error}>{error}</li>)}</ul>}<div className="mt-4"><DashboardLink to={page} tone="amber">Open configuration and detector history</DashboardLink></div></DashboardPanel>; })}</div>
  </div></AppShell>;
}
