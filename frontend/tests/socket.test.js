import assert from 'node:assert/strict';
import test from 'node:test';

import { AlertsSocketManager } from '../src/lib/socket.js';

class FakeWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances = [];

  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.CONNECTING;
    this.sent = [];
    FakeWebSocket.instances.push(this);
  }

  open() {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.();
  }

  send(value) { this.sent.push(value); }

  message(value) { this.onmessage?.({ data: value }); }

  close(code = 1000) {
    if (this.readyState === FakeWebSocket.CLOSED) return;
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.({ code });
  }
}

function createHarness({ getTicket } = {}) {
  FakeWebSocket.instances = [];
  const timers = [];
  const frames = [];
  const ticketRequest = getTicket || (async () => ({ ticket: `ticket-${FakeWebSocket.instances.length + 1}` }));
  const manager = new AlertsSocketManager({
    getTicket: ticketRequest,
    WebSocketImpl: FakeWebSocket,
    makeUrl: (ticket) => `ws://localhost:5173/api/v1/ws/alerts?ticket=${ticket}`,
    setTimer: (callback, delay) => { timers.push({ callback, delay }); return timers.length; },
    clearTimer: (id) => { if (timers[id - 1]) timers[id - 1].cancelled = true; },
    requestFrame: (callback) => { frames.push(callback); return frames.length; },
    cancelFrame: () => {},
    enqueueMicrotask: queueMicrotask,
  });
  return { manager, timers, frames };
}

async function settle() {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

test('shares one authenticated connection across subscribers and deduplicates listeners', async () => {
  let ticketRequests = 0;
  const { manager, frames } = createHarness({ getTicket: async () => ({ ticket: `ticket-${++ticketRequests}` }) });
  const firstMessages = [];
  const secondMessages = [];
  const first = manager.subscribe((message) => firstMessages.push(message));
  const second = manager.subscribe((message) => secondMessages.push(message));
  await settle();

  assert.equal(ticketRequests, 1);
  assert.equal(FakeWebSocket.instances.length, 1);
  const socket = FakeWebSocket.instances[0];
  socket.open();
  assert.equal(manager.getStatus(), 'CONNECTED');
  assert.deepEqual(socket.sent, ['subscribe']);
  socket.message('{"channel":"threat_alert"}');
  frames.shift()();
  assert.equal(firstMessages.length, 1);
  assert.equal(secondMessages.length, 1);

  first.safeClose();
  await settle();
  assert.equal(socket.readyState, FakeWebSocket.OPEN);
  second.safeClose();
  await settle();
  assert.equal(socket.readyState, FakeWebSocket.CLOSED);
  assert.equal(manager.getStatus(), 'DISCONNECTED');
});

test('StrictMode setup cleanup setup does not cancel an in-progress handshake', async () => {
  const { manager } = createHarness();
  const first = manager.subscribe(() => {});
  first.safeClose();
  const replacement = manager.subscribe(() => {});
  await settle();

  assert.equal(FakeWebSocket.instances.length, 1);
  assert.equal(FakeWebSocket.instances[0].readyState, FakeWebSocket.CONNECTING);
  replacement.safeClose();
  await settle();
});

test('reconnects after transport close with increasing bounded backoff', async () => {
  const { manager, timers } = createHarness();
  const subscription = manager.subscribe(() => {});
  await settle();
  FakeWebSocket.instances[0].close(1006);
  assert.equal(manager.getStatus(), 'RECONNECTING');
  assert.equal(timers[0].delay, 1000);

  timers[0].callback();
  await settle();
  assert.equal(FakeWebSocket.instances.length, 2);
  FakeWebSocket.instances[1].close(1006);
  assert.equal(timers[1].delay, 2000);
  subscription.safeClose();
  await settle();
});

test('caps reconnect delay at thirty seconds', async () => {
  const { manager, timers } = createHarness();
  const subscription = manager.subscribe(() => {});
  await settle();
  const observedDelays = [];

  for (let attempt = 0; attempt < 8; attempt += 1) {
    FakeWebSocket.instances.at(-1).close(1006);
    observedDelays.push(timers.at(-1).delay);
    timers.at(-1).callback();
    await settle();
  }

  assert.deepEqual(observedDelays, [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  subscription.safeClose();
  await settle();
});

test('does not retry after the authenticated ticket request is rejected', async () => {
  const error = Object.assign(new Error('unauthorized'), { response: { status: 401 } });
  const { manager, timers } = createHarness({ getTicket: async () => { throw error; } });
  const states = [];
  const subscription = manager.subscribe(() => {}, (state) => states.push(state));
  await settle();

  assert.equal(manager.getStatus(), 'AUTHENTICATION_REQUIRED');
  assert.equal(timers.length, 0);
  assert.ok(states.includes('CONNECTING'));
  assert.ok(states.includes('AUTHENTICATION_REQUIRED'));
  subscription.safeClose();
  await settle();
});
