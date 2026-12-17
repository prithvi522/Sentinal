import { Link } from 'react-router-dom';

export function DashboardMetric({ label, value, detail, tone = 'cyan' }) {
  const tones = {
    cyan: 'border-cyan-300/15 text-cyan-100',
    amber: 'border-amber-300/15 text-amber-100',
    rose: 'border-rose-300/15 text-rose-100',
    lime: 'border-lime-300/15 text-lime-100',
  };
  return <div className={`rounded-xl border bg-black/20 p-4 ${tones[tone] || tones.cyan}`}>
    <p className="text-[10px] uppercase tracking-[.18em] text-white/45">{label}</p>
    <p className="mt-2 break-words text-xl font-semibold">{value === null || value === undefined || value === '' ? 'UNAVAILABLE' : String(value)}</p>
    {detail && <p className="mt-1 text-xs text-white/40">{detail}</p>}
  </div>;
}

export function DashboardPanel({ title, subtitle, action, children, className = '' }) {
  return <section className={`rounded-2xl border border-white/10 bg-[#091426]/75 p-4 md:p-5 ${className}`}>
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div><h2 className="font-display text-lg text-white">{title}</h2>{subtitle && <p className="mt-1 text-xs text-white/45">{subtitle}</p>}</div>
      {action}
    </div>
    {children}
  </section>;
}

export function DashboardLink({ to, children, tone = 'cyan' }) {
  const tones = {
    cyan: 'border-cyan-300/30 bg-cyan-300/10 text-cyan-100 hover:bg-cyan-300/15',
    amber: 'border-amber-300/30 bg-amber-300/10 text-amber-100 hover:bg-amber-300/15',
  };
  return <Link to={to} className={`inline-flex items-center justify-center rounded-lg border px-3 py-2 text-xs font-semibold transition ${tones[tone] || tones.cyan}`}>{children}</Link>;
}

