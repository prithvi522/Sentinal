import { detectionConfigurationGuides } from '../lib/detectionConfigurationGuides';

export default function DetectorThresholdGuide({ feature }) {
  const guide = detectionConfigurationGuides[feature];
  if (!guide) return null;
  return <details className="rounded-lg border border-white/10 bg-black/15 p-3 text-xs">
    <summary className="cursor-pointer font-semibold text-cyan">{guide.title} · schema and evidence notes</summary>
    <p className="mt-3 leading-5 text-white/55">{guide.note}</p>
    <div className="mt-3 space-y-2">
      {guide.items.map(([field, range, explanation]) => <article key={field} className="rounded border border-white/10 bg-black/20 p-2.5">
        <div className="flex flex-wrap gap-x-2 gap-y-1"><code className="text-cyan">{field}</code><span className="text-white/40">{range}</span></div>
        <p className="mt-1 leading-5 text-white/60">{explanation}</p>
      </article>)}
    </div>
    <p className="mt-3 text-[10px] text-white/40">Configuration is saved only by the explicit administrator action. This guide does not supply or recommend threshold values.</p>
  </details>;
}
