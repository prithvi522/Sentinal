import assert from 'node:assert/strict';
import test from 'node:test';

import { shouldRefreshAdminDashboard } from '../src/lib/adminDashboardEvents.js';

test('admin dashboard ignores audit request events to prevent self-triggered refresh loops', () => {
  assert.equal(shouldRefreshAdminDashboard('module_status_update'), false);
});

test('admin dashboard refreshes on actual alert and saved-workflow events', () => {
  for (const channel of [
    'unidirectional_alert', 'incident_update', 'configuration_update',
    'benchmark_progress', 'safety_verification_update',
  ]) assert.equal(shouldRefreshAdminDashboard(channel), true, channel);
  assert.equal(shouldRefreshAdminDashboard('notification'), false);
});
