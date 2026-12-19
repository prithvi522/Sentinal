import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Database, Radio, ShieldAlert, ShieldCheck } from 'lucide-react';
import AppShell from '../components/AppShell';
import { api } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { assembleIntegrityHealth } from '../lib/integrityHealth';
import { getSecurityCenterOverview } from '../lib/securityCenter';

export default function IntegrityMonitor() {
  const { user } = useAuth();
  const [health, setHealth] = useState(null);
  const [securityState, setSecurityState] = useState(null);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      const [ingestionResult, captureResult, readinessResult, securityResult] = await Promise.allSettled([
        api.get('/unidirectional/captures/health'),
        api.get('/unidirectional/live/status'),
        user?.role === 'admin'
          ? api.get('/unidirectional/live/operations/status')
          : Promise.resolve({ data: null }),
        getSecurityCenterOverview(),
      ]);
      if (!alive) return;
      const ingestion = ingestionResult.status === 'fulfilled' ? ingestionResult.value.data : null;
      const capture = captureResult.status === 'fulfilled' ? captureResult.value.data : null;
      const readiness = readinessResult.status === 'fulfilled' ? readinessResult.value.data : null;
      setHealth(assembleIntegrityHealth(ingestion, capture, readiness));
      if (securityResult.status === 'fulfilled') setSecurityState(securityResult.value.state);
    };
    void load();
    const timer = window.setInterval(load, 15000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [user?.role]);

  const statusCards = [
    { label: 'Backend', value: health?.status, icon: ShieldCheck },
    { label: 'Database', value: health?.database, icon: Database },
    { label: 'Passive capture', value: health?.capture?.status, icon: Radio },
    { label: 'PCAP parser', value: health?.pcap_parser, icon: ShieldAlert },
  ];

  return (
    <AppShell>
      <div className="space-y-5">
        <div className="glass-card p-5 border border-cyan/15">
          <p className="text-xs uppercase tracking-[0.25em] text-white/40">Service and ingestion health</p>
          <h1 className="font-display text-3xl text-cyan mt-2">Observed component status</h1>
          <p className="text-white/60 mt-2">Host CPU, memory, firewall enforcement, and AI workload measurements are not connected to this application.</p>
        </div>

        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {statusCards.map((item) => (
            <motion.div key={item.label} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
              <div className="flex items-center justify-between gap-3">
                <p className="text-white/40 text-xs uppercase tracking-[0.2em]">{item.label}</p>
                <item.icon size={16} className="text-cyan-300" />
              </div>
              <p className="mt-2 text-2xl text-white">{item.value || 'Unavailable'}</p>
            </motion.div>
          ))}
        </div>

        <div className="grid gap-4 xl:grid-cols-2">
          <div className="glass-card p-4 border border-white/10 space-y-4">
            <h2 className="font-display text-xl text-cyan">Measured ingest counters</h2>
            {[
              ['Packets received', health?.capture?.records_received],
              ['Packets validated', health?.capture?.records_validated],
              ['Detection workers running', health?.sih_workers],
              ['Database', health?.database],
              ['Metadata storage', health?.metadata_storage],
            ].map(([label, value]) => (
              <div key={label} className="flex items-center justify-between border-b border-white/10 pb-2 text-sm">
                <span className="text-white/55">{label}</span>
                <span className="text-cyan">{value ?? 'Unavailable'}</span>
              </div>
            ))}
          </div>

          <div className="glass-card p-4 border border-white/10 terminal-box">
            <p className="text-xs uppercase tracking-[0.2em] text-white/40 mb-3">Configuration and errors</p>
            <div className="space-y-2 text-sm text-lime-200">
              <p>&gt; Security mode: {securityState?.mode || 'Unavailable'}</p>
              <p>&gt; Capture interface: {health?.capture?.interface || 'None selected'}</p>
              <p>&gt; Capture status: {health?.capture?.status || 'Unavailable'}</p>
              <p>&gt; Capture error: {health?.capture?.error || 'None reported'}</p>
              <p>&gt; Service health reason: {health?.reason || 'No health check error reported'}</p>
              <p>&gt; Physical one-way isolation: {health?.physical_one_way_isolation || 'Not verified by software'}</p>
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
