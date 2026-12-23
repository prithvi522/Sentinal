import assert from 'node:assert/strict';
import test from 'node:test';
import { moduleRouteFor, ROUTES } from '../src/lib/routes.js';
import {
  clearSavedRouteScrollPositions,
  restoreRouteScrollPosition,
  saveRouteScrollPosition,
} from '../src/lib/routeScrollRestoration.js';

test('nested route scroll restores per browser history entry', () => {
  clearSavedRouteScrollPositions();
  const page = { scrollTop: 428 };
  saveRouteScrollPosition(page, 'feature-1-entry');
  page.scrollTop = 92;
  restoreRouteScrollPosition(page, 'feature-2-entry');
  assert.equal(page.scrollTop, 0, 'a new history entry opens at the page content start');
  page.scrollTop = 73;
  saveRouteScrollPosition(page, 'feature-2-entry');
  restoreRouteScrollPosition(page, 'feature-1-entry');
  assert.equal(page.scrollTop, 428, 'Back restores the previous nested scroll container');
  restoreRouteScrollPosition(page, 'feature-2-entry');
  assert.equal(page.scrollTop, 73, 'Forward restores that entry’s nested position');
  restoreRouteScrollPosition(page, 'direct-feature-entry', 256);
  assert.equal(page.scrollTop, 256, 'a new feature route starts at its content anchor beneath the sticky shell header');
  clearSavedRouteScrollPositions();
});

test('feature navigation targets stay on feature pages and unknown status keys never fall back to the dashboard', () => {
  assert.equal(moduleRouteFor('threat_intel', '/admin/dashboard'), '/threat-intel');
  assert.equal(moduleRouteFor('reporting', '/admin/dashboard'), '/admin/dashboard');
  assert.equal(moduleRouteFor('unknown_module', '/admin/dashboard'), null);
  assert.equal(ROUTES.feature1, '/unidirectional-defense/traffic-ingestion');
  assert.equal(ROUTES.feature13, '/unidirectional-defense/one-way-safety');
});
