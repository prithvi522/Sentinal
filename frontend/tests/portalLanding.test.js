import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const page = await readFile(new URL('../src/pages/PortalLanding.jsx', import.meta.url), 'utf8');
const styles = await readFile(new URL('../src/styles/portal-landing.css', import.meta.url), 'utf8');

test('landing page retains the existing role-based redirects and login destinations', () => {
  assert.match(page, /dashboardPathForRole\(user\?\.role\)/);
  assert.match(page, /<Navigate to=\{dashboardPath\} replace \/>/);
  assert.match(page, /to="\/admin\/login"/);
  assert.match(page, /to="\/analyst\/login"/);
});

test('landing page renders its shield as inline SVG with outline, check, and traveling glow strokes', () => {
  assert.match(page, /<svg className=\{className\} viewBox="0 0 64 72"/);
  assert.match(page, /portal-shield__outline/);
  assert.match(page, /portal-shield__glint/);
  assert.match(page, /portal-shield__check/);
  assert.match(page, /const shieldPath = 'M32 4C[\s\S]*?C46\.4 11\.3 38\.7 8\.3 32 4Z'/);
  assert.doesNotMatch(page, /LockKeyhole|portal-art__lock/);
  assert.doesNotMatch(page, /<img[^>]+shield/i);
});

test('landing reveal is staggered, responsive, visible without animation, and honors reduced motion', () => {
  assert.match(styles, /portal-shield-draw 900ms/);
  assert.match(styles, /portal-check-draw 510ms/);
  assert.match(styles, /portal-shield-glow-in 520ms/);
  assert.match(styles, /portal-reveal--analyst \{ animation-delay: 1120ms/);
  assert.match(styles, /@media \(max-width: 760px\)[\s\S]*?\.portal-cards \{ grid-template-columns: minmax\(0, 1fr\)/);
  assert.match(styles, /\.portal-hero \{[\s\S]*?min-height: clamp\(300px, 37vh, 390px\)/);
  assert.match(styles, /@media \(min-width: 761px\) and \(max-height: 850px\)/);
  assert.match(styles, /\.portal-title__second \{[\s\S]*?white-space: nowrap/);
  assert.match(styles, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(styles, /\.portal-shield__outline,[\s\S]*?stroke-dashoffset: 0 !important/);
  assert.match(styles, /\.portal-landing a:focus-visible/);
});
