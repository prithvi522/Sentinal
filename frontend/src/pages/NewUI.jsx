import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import AppShell from '../components/AppShell';
import KpiCard from '../components/KpiCard';
import SecurityScoreMeter from '../components/SecurityScoreMeter';
import { getEnterpriseDashboard } from '../lib/dashboard';

export default function NewUI() {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const metrics = await getEnterpriseDashboard();
        if (active) setData(metrics);
      } catch {
        if (active) setError('Dashboard data is unavailable.');
      }
    };
    void load();
    return () => { active = false; };
  }, []);

  const events = data?.recent_threats || [];

  return (
    <AppShell>
      <div className="space-y-6">
        <header>
          <h1 className="font-display text-3xl text-cyan">SentinelAI Overview</h1>
          <p className="text-white/70">Values come from stored scan and non-simulated threat records.</p>
        </header>

        {error && <div role="status" className="rounded-xl border border-warning/40 bg-warning/10 p-3 text-warning">{error}</div>}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2 space-y-4">
            <div className="glass-card p-4">
              <h2 className="font-display text-xl text-lime">Stored records</h2>
              <div className="mt-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
                <KpiCard title="Derived Security Score" value={data?.security_score ?? null} subtitle={data?.security_score_method || 'Insufficient source data'} />
                <KpiCard title="Non-simulated Threat Events" value={data?.total_threats ?? null} accent="danger" />
                <KpiCard title="Active Scans" value={data?.active_scans ?? null} />
              </div>
            </div>

            <div className="glass-card p-4">
              <h3 className="font-display text-lg text-cyan">Recent non-simulated events</h3>
              <div className="mt-3 space-y-2">
                {events.map((event) => (
                  <div key={event.id} className="rounded-xl border border-white/10 p-3 flex items-center justify-between gap-3">
                    <div>
                      <p className="font-medium text-white">{event.event_type || 'Security event'}</p>
                      <p className="text-white/60 text-sm">{event.created_at ? new Date(event.created_at).toLocaleString() : 'Timestamp unavailable'} · {event.severity || 'Severity unavailable'}</p>
                    </div>
                    <span className="text-xs text-cyan">{event.origin || 'Source unavailable'}</span>
                  </div>
                ))}
                {!events.length && <p className="text-sm text-white/55">No stored non-simulated threat events are available.</p>}
              </div>
            </div>
          </div>

          <aside className="space-y-4">
            <div className="glass-card p-4 text-center">
              <p className="text-xs uppercase text-white/40">Derived Security Score</p>
              <div className="mt-3"><SecurityScoreMeter score={data?.security_score ?? null} /></div>
            </div>

            <div className="glass-card p-4">
              <h4 className="text-sm text-white/60">Recommendations</h4>
              <p className="text-cyan font-medium mt-2">{data?.ai_recommendations?.length ?? 'Unavailable'} available</p>
            </div>
          </aside>
        </div>

        <div className="glass-card p-4">
          <h3 className="font-display text-lg text-cyan">Workflows</h3>
          <p className="text-white/60 mt-2">Open a module to submit a scan, inspect an alert, or review a report.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button onClick={() => navigate('/analyst')} className="px-4 py-2 rounded bg-cyan text-black font-semibold">Open Analyst</button>
            <button onClick={() => navigate('/copilot')} className="px-4 py-2 rounded border border-cyan text-cyan">Open Copilot</button>
            <button onClick={() => navigate('/incident-response')} className="px-4 py-2 rounded border border-warning text-warning">Incident Response</button>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
