import { memo } from 'react';
import { motion } from 'framer-motion';

function AlertTicker({ alerts = [], title = 'Live Threat Feed', subtitle = 'Real-time SOC alerts' }) {
  const visibleAlerts = alerts.slice(0, 12);

  return (
    <div className="glass-card p-4 overflow-hidden will-change-transform">
      <div className="flex items-center justify-between mb-3">
        <h2 className="font-display text-lg text-danger">{title}</h2>
        <span className="text-xs text-white/60">{subtitle}</span>
      </div>
      <div className="space-y-2 max-h-64 overflow-y-auto pr-2">
        {visibleAlerts.length === 0 && <p className="text-white/70 text-sm">No active alerts yet.</p>}
        {visibleAlerts.map((alert, idx) => (
          (() => {
            const isSimulated = alert.simulated === true || ['demo_feed', 'demo_simulation', 'attack_simulator', 'sih_demo', 'sih_replay', 'sih_benchmark'].includes(alert.origin);
            const supporting = alert.supporting_features || alert.evidence?.supporting_features || [];
            const source = alert.source_ip || (typeof alert.source === 'string' ? alert.source : '');
            return (
          <motion.div
            key={`${alert.event_type}-${idx}`}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18 }}
            className="p-3 rounded-lg border border-danger/40 bg-danger/10 transform-gpu"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="font-semibold text-danger uppercase tracking-wide">{alert.threat_class || alert.event_type}</p>
              <span className={`rounded border px-2 py-0.5 text-[10px] uppercase tracking-wider ${isSimulated ? 'border-amber-300/30 bg-amber-300/10 text-amber-200' : alert.origin === 'sih26145' ? 'border-cyan/30 bg-cyan/10 text-cyan' : 'border-white/15 text-white/55'}`}>
                {isSimulated ? 'DEMO / SIMULATED' : alert.origin === 'sih26145' ? 'SENTINELAI DETECTION' : alert.system ? 'SYSTEM NOTIFICATION' : 'SECURITY EVENT'}
              </span>
            </div>
            <p className="text-sm text-white/80">{alert.description}</p>
            <p className="text-xs text-white/60 mt-1">
              Source: {source || 'Unavailable'} | Severity: {alert.severity || 'INFO'}
            </p>
            {alert.origin === 'sih26145' && <p className="text-xs text-white/60 mt-1">Time: {alert.timestamp || alert.created_at || 'Unavailable'} | Flow: {alert.flow_id || 'Unavailable'} | Rule evidence strength: {alert.confidence == null ? 'Unavailable' : `${Math.round(alert.confidence * 1000) / 10}%`} ({alert.evidence?.confidence_interpretation || alert.confidence_interpretation || 'not a calibrated probability'})</p>}
            {alert.origin === 'sih26145' && supporting.length > 0 && <div className="mt-2 space-y-1 text-xs text-cyan/80">{supporting.map((item, index) => <p key={`${item.detector || 'feature'}-${index}`}>{item.detector || 'Supporting feature'}: {Object.entries(item.features || item).filter(([key]) => key !== 'detector').map(([key, value]) => `${key}=${typeof value === 'object' ? JSON.stringify(value) : value}`).join(', ')}</p>)}</div>}
          </motion.div>
            );
          })()
        ))}
      </div>
    </div>
  );
}

export default memo(AlertTicker);
