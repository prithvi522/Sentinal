import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { matchRoutes, redirect } from 'react-router-dom';
import { FEATURE_ROUTES, ROUTES } from '../src/lib/routes.js';

const app = await readFile(new URL('../src/App.jsx', import.meta.url), 'utf8');
const registeredPaths = [
  ...[...app.matchAll(/path: '([^']+)'/g)].map((match) => match[1]),
  ...[...app.matchAll(/path: ROUTES\.([A-Za-z0-9_]+)/g)].map((match) => ROUTES[match[1]]),
];
const routeFixtures = [...new Set(registeredPaths)].map((path) => ({ path }));

test('React Router matches every registered route and direct feature deep link', () => {
  const paths = new Set([
    ...registeredPaths.filter((path) => path !== '*'),
    ...FEATURE_ROUTES.map(({ path }) => path),
  ]);
  for (const path of paths) {
    const matches = matchRoutes(routeFixtures, path);
    assert.equal(matches?.at(-1)?.route.path, path, `route does not match directly: ${path}`);
  }
});

test('malformed and unusually long paths resolve safely to the existing fallback route', () => {
  const malformedPath = `${ROUTES.feature1}/%E0%A4%A`;
  const longPath = `${ROUTES.feature1}/${'x'.repeat(4096)}${'/'.repeat(64)}`;

  assert.equal(matchRoutes(routeFixtures, '/not-a-registered-route')?.at(-1)?.route.path, '*');
  assert.equal(matchRoutes(routeFixtures, malformedPath)?.at(-1)?.route.path, '*');
  assert.equal(matchRoutes(routeFixtures, longPath)?.at(-1)?.route.path, '*');
});

test('nested splat routes preserve the complete remainder of a deep path', () => {
  const matches = matchRoutes([{ path: '/nested/*' }], '/nested/feature/deep-link');
  assert.equal(matches?.at(-1)?.params['*'], 'feature/deep-link');
});

test('redirect rejects the tab-character protocol-relative normalization bypass', () => {
  assert.throws(
    () => redirect(`/${String.fromCharCode(9)}//attacker.example`),
    /External navigation is not allowed/,
  );
});
