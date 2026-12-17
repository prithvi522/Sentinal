import { Activity, ArrowRight, ArrowUpRight, ShieldCheck, Waypoints } from 'lucide-react';
import { Link, Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { dashboardPathForRole } from '../lib/authPortals';
import '../styles/portal-landing.css';

const shieldPath = 'M32 4C25.3 8.3 17.6 11.3 9 13.7v17.8C9 47.2 18.1 59.2 32 68c13.9-8.8 23-20.8 23-36.5V13.7C46.4 11.3 38.7 8.3 32 4Z';

function ShieldMark({ className = '' }) {
  return (
    <svg className={className} viewBox="0 0 64 72" fill="none" aria-hidden="true" focusable="false">
      <path className="portal-shield__outline" d={shieldPath} />
      <path className="portal-shield__glint" d={shieldPath} />
      <path className="portal-shield__check" d="m21 36.5 7.5 7.5a2.4 2.4 0 0 0 3.6-.2L44 28" />
    </svg>
  );
}

function NetworkArtwork() {
  return (
    <div className="portal-art" aria-hidden="true">
      <svg className="portal-art__network" viewBox="0 0 560 360" fill="none">
        <path d="M42 162c59-77 101-82 150-38s91 35 139-13 102-54 187 6M18 231c77-49 115-41 173 3s89 34 132 2 103-29 219 23M115 67c39 39 62 45 98 28s63-53 110-49 70 23 108 1" />
        <path d="M83 98 168 157l74-31 91 38 83-53 82 22M68 272l94-38 74 36 95-44 104 21 73-35" />
        <g className="portal-art__nodes">
          <circle cx="83" cy="98" r="3" /><circle cx="168" cy="157" r="3" /><circle cx="242" cy="126" r="3" />
          <circle cx="333" cy="164" r="3" /><circle cx="416" cy="111" r="3" /><circle cx="498" cy="133" r="3" />
          <circle cx="68" cy="272" r="3" /><circle cx="162" cy="234" r="3" /><circle cx="236" cy="270" r="3" />
          <circle cx="331" cy="226" r="3" /><circle cx="435" cy="247" r="3" /><circle cx="508" cy="212" r="3" />
        </g>
      </svg>
      <div className="portal-art__orbit portal-art__orbit--wide" />
      <div className="portal-art__orbit portal-art__orbit--small" />
      <div className="portal-art__platform" />
      <div className="portal-art__shield">
        <ShieldMark className="portal-art__shield-mark" />
      </div>
      <div className="portal-art__caption"><span /> ACCESS CONTROL · ROLE VERIFIED</div>
    </div>
  );
}

export default function PortalLanding() {
  const { user, loading } = useAuth();
  const dashboardPath = dashboardPathForRole(user?.role);

  if (loading) {
    return <div className="portal-loading" role="status">Verifying your SentinelAI account…</div>;
  }
  if (dashboardPath) return <Navigate to={dashboardPath} replace />;

  return (
    <main className="portal-landing" id="home">
      <div className="portal-landing__ambient" aria-hidden="true" />
      <div className="portal-shell">
        <header className="portal-header portal-reveal portal-reveal--brand">
          <Link to="/" className="portal-brand" aria-label="SentinelAI OS home">
            <span className="portal-brand__icon"><ShieldMark className="portal-brand__shield" /></span>
            <span className="portal-brand__copy">
              <span className="portal-brand__wordmark">Sentinel<span>AI</span> OS</span>
              <span className="portal-brand__subtitle">Security Operations Platform</span>
            </span>
          </Link>
          <nav className="portal-nav" aria-label="Main navigation">
            <a className="portal-nav__link portal-nav__link--active" href="#home">Home</a>
            <a className="portal-nav__link" href="#portals">Portals</a>
            <a className="portal-nav__link" href="#about">About</a>
          </nav>
          <div className="portal-access"><span className="portal-access__dot" /> Existing account access</div>
        </header>

        <section className="portal-hero" aria-labelledby="portal-title">
          <div className="portal-hero__copy">
            <p className="portal-eyebrow portal-reveal portal-reveal--eyebrow"><ShieldCheck size={16} /> Choose your secure workspace</p>
            <h1 className="portal-title portal-reveal portal-reveal--title" id="portal-title">
              <span>One platform.</span>
              <span className="portal-title__second"><em>Two</em> protected portals.</span>
            </h1>
            <p className="portal-description portal-reveal portal-reveal--description" id="about">
              Sign in through the portal assigned to your existing SentinelAI account. Access is verified against your current account role.
            </p>
            <div className="portal-hero__actions portal-reveal portal-reveal--actions">
              <a className="portal-button portal-button--primary" href="#portals">Get started <ArrowRight size={17} /></a>
              <a className="portal-button portal-button--quiet" href="#portals"><ShieldCheck size={17} /> Explore the portals</a>
            </div>
          </div>
          <NetworkArtwork />
        </section>

        <section className="portal-cards" id="portals" aria-label="Choose a portal">
          <article className="portal-card portal-card--admin portal-reveal portal-reveal--admin">
            <div className="portal-card__icon"><Waypoints size={25} strokeWidth={1.8} /></div>
            <div className="portal-card__copy">
              <p className="portal-card__eyebrow">System control center</p>
              <h2>Administrator Portal</h2>
              <p>Manage protected configuration, approved sensors, models, incidents, and verification workflows.</p>
            </div>
            <Link className="portal-card__button" to="/admin/login">Administrator sign in <ArrowRight size={17} /></Link>
            <span className="portal-card__watermark" aria-hidden="true"><ShieldCheck /></span>
          </article>

          <article className="portal-card portal-card--analyst portal-reveal portal-reveal--analyst">
            <div className="portal-card__icon"><Activity size={25} strokeWidth={1.8} /></div>
            <div className="portal-card__copy">
              <p className="portal-card__eyebrow">Security operations center</p>
              <h2>Security Analyst Portal</h2>
              <p>Review authorized dashboard telemetry, detection status, alerts, and investigation work.</p>
            </div>
            <Link className="portal-card__button" to="/analyst/login">Analyst sign in <ArrowRight size={17} /></Link>
            <span className="portal-card__watermark portal-card__watermark--analyst" aria-hidden="true"><Activity /></span>
          </article>
        </section>

        <footer className="portal-footer portal-reveal portal-reveal--footer">
          <span className="portal-footer__rule" />
          <p><ShieldCheck size={16} /> SentinelAI OS <span>•</span> Smarter Security. Safer Tomorrow.</p>
          <Link to="/analyst/login" className="portal-footer__link">Analyst sign in <ArrowUpRight size={14} /></Link>
          <span className="portal-footer__rule" />
        </footer>
      </div>
    </main>
  );
}
