import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyApiFailure } from '../src/lib/apiFailure.js';

test('API failures retain safe authentication, authorization, route, and server states', () => {
  assert.deepEqual(classifyApiFailure({ response: { status: 401 } }), {
    state: 'AUTHENTICATION_REQUIRED',
    message: 'The backend rejected the session (HTTP 401). Sign in again.',
    httpStatus: 401,
  });
  assert.equal(classifyApiFailure({ response: { status: 403 } }).state, 'ACCESS_DENIED');
  assert.equal(classifyApiFailure({ response: { status: 404 } }).state, 'ROUTE_NOT_FOUND');
  assert.equal(classifyApiFailure({ response: { status: 503 } }).state, 'BACKEND_ERROR');
});

test('API failures without an HTTP response identify proxy/backend reachability safely', () => {
  const failure = classifyApiFailure(new Error('socket hang up'));
  assert.equal(failure.state, 'BACKEND_UNREACHABLE');
  assert.equal(failure.httpStatus, null);
  assert.match(failure.message, /Vite API proxy and backend availability/);
  assert.doesNotMatch(failure.message, /socket hang up/);
});
