import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyApiFailure } from '../src/lib/apiFailure.js';

test('API failures distinguish expired sessions, read-only writes, validation, routes, and backend failures', () => {
  assert.deepEqual(classifyApiFailure({ response: { status: 401 } }), {
    state: 'SESSION_EXPIRED',
    message: 'Session expired. Please sign in again.',
    httpStatus: 401,
  });
  assert.equal(classifyApiFailure({ response: { status: 403 } }).state, 'READ_ONLY');
  assert.match(classifyApiFailure({ response: { status: 403 } }).message, /contact your SentinelAI administrator/i);
  assert.equal(classifyApiFailure({ response: { status: 422 } }).state, 'INVALID_CONFIGURATION');
  assert.equal(classifyApiFailure({ response: { status: 404 } }).state, 'ROUTE_NOT_FOUND');
  assert.equal(classifyApiFailure({ response: { status: 503 } }).state, 'BACKEND_UNAVAILABLE');
});

test('API failures without an HTTP response identify proxy/backend reachability safely', () => {
  const failure = classifyApiFailure(new Error('socket hang up'));
  assert.equal(failure.state, 'BACKEND_UNREACHABLE');
  assert.equal(failure.httpStatus, null);
  assert.match(failure.message, /Check backend connectivity/);
  assert.doesNotMatch(failure.message, /socket hang up/);
});
