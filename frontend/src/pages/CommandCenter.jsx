import { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, ShieldCheck, Zap, Radio, Gauge, Terminal, Brain, MapPinned } from 'lucide-react';
import AppShell from '../components/AppShell';
import SecurityScoreMeter from '../components/SecurityScoreMeter';
import AlertTicker from '../components/AlertTicker';
import { createAlertsSocket } from '../lib/socket';
import { getSecurityCenterOverview } from '../lib/securityCenter';
import { api } from '../lib/api';

function MatrixOverlay() {
  const columns = useMemo(() => Array.from({ length: 10 }, (_, index) => index), []);
  return (
    <div className="matrix-background">
      <div className="matrix-grid" />
      <div className="radar-pulse" />
      {columns.map((column) => (
        <div key={column} className="matrix-column" style={{ left: `${column * 11}%`, animationDuration: `${9 + column % 4}s` }}>
          {`01101010\n11010101\n00110110\n10101001\n01101110`}
        </div>
      ))}
    </div>
  );
}

export default function CommandCenter() {
  const [overview, setOverview] = useState(null);
  const [dashboardMetrics, setDashboardMetrics] = useState(null);
  const [trafficData, setTrafficData] = useState(null);
  const [captureData, setCaptureData] = useState(null);
  const [healthData, setHealthData] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [demoAlerts, setDemoAlerts] = useState([]);
  const [activity, setActivity] = useState([]);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      const [security, dashboard, traffic, capture, health] = await Promise.allSettled([
        getSecurityCenterOverview(),
        api.get('/dashboard/metrics'),
        api.get('/unidirectional/overview'),
        api.get('/unidirectional/live/status'),
        api.get('/health', { validateStatus: (status) => status < 600 }),
      ]);
      if (!alive) return;
      if (security.status === 'fulfilled') setOverview(security.value);
      if (dashboard.status === 'fulfilled') setDashboardMetrics(dashboard.value.data);
      if (traffic.status === 'fulfilled') setTrafficData(traffic.value.data);
      if (capture.status === 'fulfilled') setCaptureData(capture.value.data);
      if (health.status === 'fulfilled') setHealthData(health.value.data);
    };
    load();

    const socket = createAlertsSocket((evt) => {
      if (evt?.channel === 'unidirectional_alert' && evt.payload?.origin === 'sih26145' && evt.payload?.simulated !== true) {
        setAlerts((prev) => [{ ...evt.payload, event_type: evt.payload.threat_class || evt.payload.event_type || evt.payload.title || 'Security event', description: evt.payload.description || evt.payload.message || '', severity: evt.payload.severity || evt.payload.tone }, ...prev].slice(0, 12));
        setActivity((prev) => [{ severity: evt.payload.severity || 'INFO', text: `${evt.payload.threat_class || 'Detection alert'} from flow ${evt.payload.flow_id || 'unknown'}` }, ...prev].slice(0, 12));
      }
      if (evt?.channel === 'notification' && evt.payload) {
        setAlerts((prev) => [{ ...evt.payload, system: true, origin: 'security_module', event_type: evt.payload.title || 'System notification', description: evt.payload.message || '' }, ...prev].slice(0, 12));
      }
      if (['demo_notification', 'attack_simulation', 'simulation_alert', 'unidirectional_demo_alert'].includes(evt?.channel) && evt.payload) {
        const payload = evt.payload;
        setDemoAlerts((prev) => [{ ...payload, simulated: true, event_type: payload.title || payload.attack || payload.event_type || payload.threat_class || 'Demo event', description: payload.message || payload.description || `${payload.severity || 'INFO'} simulated event` }, ...prev].slice(0, 12));
      }
    });

    const timer = window.setInterval(load, 15000);
    return () => {
      alive = false;
      window.clearInterval(timer);
      if (typeof socket.safeClose === 'function') socket.safeClose(); else socket.close();
    };
  }, []);

  const prediction = overview?.prediction || {};
  const recommendations = overview?.recommendations || {};
  const state = overview?.state || {};
  const alertsCount = alerts.filter((item) => item.simulated !== true && item.system !== true).length;
  const observedMetrics = [
    { name: 'Packets / second', value: trafficData?.traffic?.packets_per_second, unit: 'pps' },
    { name: 'Bytes / second', value: trafficData?.traffic?.bytes_per_second, unit: 'B/s' },
    { name: 'Retained flows', value: trafficData?.traffic?.retained_flows, unit: '' },
    { name: 'Queue depth', value: trafficData?.pipeline?.queue_depth, unit: '' },
    { name: 'Running workers', value: trafficData?.pipeline?.workers, unit: '' },
  ];

  return (
    <AppShell>
      <div className="relative min-h-[calc(100vh-8rem)] overflow-hidden rounded-[2rem] border border-white/10 bg-black/35 p-4 md:p-6">
        <MatrixOverlay />
        <div className="relative z-10 space-y-5">
          <div className="glass-card p-5 border border-cyan/20 bg-black/30">
            <p className="text-xs uppercase tracking-[0.28em] text-white/40">Cybersecurity Command Center</p>
            <h1 className="font-display text-3xl md:text-5xl text-cyan mt-2">Security Operations Overview</h1>
            <p className="text-white/65 mt-2 max-w-3xl">Security records, passive traffic telemetry, and local rule-based forecasts. Values are shown only when a source supplies them.</p>
          </div>

          <div className="grid gap-4 xl:grid-cols-12">
            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-5 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div><p className="text-xs uppercase tracking-[0.25em] text-white/40">Passive source</p><h2 className="font-display text-xl text-lime mt-1">Observed detection status</h2></div>
                <MapPinned size={18} className="text-cyan" />
              </div>
              <div className="space-y-3 text-sm">
                <p className="rounded-xl border border-white/10 bg-black/25 p-3">Capture: <span className="text-cyan">{captureData?.status || 'Unavailable'}</span></p>
                <p className="rounded-xl border border-white/10 bg-black/25 p-3">Interface: <span className="text-cyan">{captureData?.interface || 'Not selected'}</span></p>
                <p className="rounded-xl border border-white/10 bg-black/25 p-3">Source: <span className="text-cyan">{trafficData?.source_status?.state || 'Unavailable'}</span></p>
                <p className="rounded-xl border border-white/10 bg-black/25 p-3">Backend / database: <span className="text-cyan">{healthData?.status || 'Unavailable'} / {healthData?.database || 'Unavailable'}</span></p>
                <p className="text-white/45 text-xs">Software cannot verify physical one-way isolation.</p>
              </div>
            </motion.div>

            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-4 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">AI Assistant Panel</p>
                  <h2 className="font-display text-xl text-cyan mt-1">Command status</h2>
                </div>
                <Brain size={18} className="text-cyan" />
              </div>
              <div className="space-y-3">
                <div className="rounded-2xl border border-white/10 bg-black/25 p-3">
                  <p className="text-white/40 text-xs uppercase tracking-[0.2em]">Prediction</p>
                  <p className="text-white mt-1">{prediction.prediction || prediction.reason || 'Forecast unavailable'}</p>
                </div>
                <div className="rounded-2xl border border-white/10 bg-black/25 p-3">
                  <p className="text-white/40 text-xs uppercase tracking-[0.2em]">Recommendation</p>
                  <p className="text-white mt-1">{(recommendations.recommendations || [])[0]?.text || 'No recommendation yet'}</p>
                </div>
                <div className="terminal-box min-h-40">
                  <p className="text-lime-200">&gt; {state.last_action || 'No security mode change recorded.'}</p>
                  <p className="text-lime-200">&gt; {prediction.recommended_action || 'No forecast action is available.'}</p>
                  <p className="text-lime-200">&gt; {state.mode ? `Mode: ${state.mode}` : 'Mode unavailable'}</p>
                </div>
              </div>
            </motion.div>

            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-3 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Security Score</p>
                  <h2 className="font-display text-xl text-cyan mt-1">Derived score</h2>
                </div>
                <ShieldCheck size={18} className="text-cyan" />
              </div>
              <SecurityScoreMeter score={dashboardMetrics?.security_score ?? null} />
              <div className="mt-3 rounded-2xl border border-white/10 bg-black/25 p-3 text-sm text-white/70">
                <p className="text-white/40 text-xs uppercase tracking-[0.2em]">Stored non-simulated threat events</p>
                <p className="text-2xl text-rose-200 mt-1">{dashboardMetrics?.total_threats ?? alertsCount}</p>
              </div>
            </motion.div>
          </div>

          <div className="grid gap-4 xl:grid-cols-12">
            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-5 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Live Threat Feed</p>
                  <h2 className="font-display text-xl text-lime mt-1">Detection alerts</h2>
                </div>
                <Zap size={18} className="text-lime" />
              </div>
              <div className="space-y-4">
                <AlertTicker alerts={alerts} title="Security and system notifications" subtitle="Sources are labeled; demo events are separate" />
                {demoAlerts.length > 0 && <AlertTicker alerts={demoAlerts} title="Demo notifications" subtitle="DEMO / SIMULATED — excluded from detection counts" />}
              </div>
            </motion.div>

            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-4 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Terminal Console</p>
                  <h2 className="font-display text-xl text-cyan mt-1">Telemetry feed</h2>
                </div>
                <Terminal size={18} className="text-cyan" />
              </div>
              <div className="terminal-box min-h-64 max-h-72 overflow-y-auto">
                {(activity.length ? activity : [
                  { severity: 'INFO', text: 'No activity events received.' },
                ]).map((item, index) => (
                  <p key={`${item.text}-${index}`} className="mb-1 text-lime-200">[{item.severity}] {item.text}</p>
                ))}
              </div>
            </motion.div>

            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 xl:col-span-3 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Observed Pipeline</p>
                  <h2 className="font-display text-xl text-cyan mt-1">Traffic measurements</h2>
                </div>
                <Gauge size={18} className="text-cyan" />
              </div>
              <div className="space-y-3">
                {observedMetrics.map((item) => <div key={item.name} className="flex justify-between border-b border-white/10 pb-2 text-sm"><span className="text-white/60">{item.name}</span><span className="text-cyan">{item.value == null ? 'Unavailable' : `${item.value} ${item.unit}`}</span></div>)}
              </div>
            </motion.div>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Threat Forecast</p>
                  <h2 className="font-display text-xl text-lime mt-1">Local rule output</h2>
                </div>
                <AlertTriangle size={18} className="text-amber-300" />
              </div>
              <div className="grid gap-3 md:grid-cols-3">
                {(prediction.prediction_cards || []).map((card) => (
                  <div key={card.title} className="rounded-2xl border border-white/10 bg-black/25 p-3">
                    <p className="text-white/40 text-xs uppercase tracking-[0.2em]">{card.title}</p>
                    <p className="text-2xl text-cyan mt-2">{card.value}</p>
                    <p className="text-xs text-white/55 mt-1">{card.hint}</p>
                  </div>
                ))}
              </div>
              <div className="mt-3 rounded-2xl border border-white/10 bg-black/25 p-3">
                <p className="text-xs uppercase tracking-[0.2em] text-white/40">Recommended defense action</p>
                <p className="text-white mt-1">{prediction.recommended_action || prediction.reason || 'No recommendation is available.'}</p>
                <p className="text-xs text-white/45 mt-2">{prediction.method || prediction.source || 'No forecast source available'}</p>
              </div>
            </motion.div>

            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="glass-card p-4 border border-white/10">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <p className="text-xs uppercase tracking-[0.25em] text-white/40">Local Recommendations</p>
                  <h2 className="font-display text-xl text-cyan mt-1">Priority response plan</h2>
                </div>
                <Radio size={18} className="text-cyan" />
              </div>
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {(recommendations.recommendations || []).map((item) => (
                  <div key={item.text} className={`rounded-2xl border p-3 ${item.priority === 'critical' ? 'border-rose-500/40 bg-rose-500/10' : item.priority === 'high' ? 'border-orange-500/40 bg-orange-500/10' : 'border-cyan/20 bg-cyan/5'}`}>
                    <p className="text-white">{item.text}</p>
                    <p className="text-xs uppercase tracking-[0.2em] text-white/45 mt-1">Priority: {item.priority}</p>
                  </div>
                ))}
                {!(recommendations.recommendations || []).length && <p className="text-sm text-white/55">{recommendations.reason || 'No recommendation rules matched available records.'}</p>}
              </div>
            </motion.div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
