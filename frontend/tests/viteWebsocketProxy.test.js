import assert from 'node:assert/strict';
import test from 'node:test';

test('Vite forwards API WebSocket upgrades to the configured backend port', async () => {
  const previousPort = process.env.SENTINEL_BACKEND_PORT;
  process.env.SENTINEL_BACKEND_PORT = '8123';
  try {
    const { default: config } = await import(`../vite.config.js?proxy-test=${Date.now()}`);
    assert.equal(config.server.port, 5173);
    assert.equal(config.server.proxy['/api/v1'].ws, true);
    assert.equal(config.server.proxy['/api/v1'].target, 'http://127.0.0.1:8123');
  } finally {
    if (previousPort === undefined) delete process.env.SENTINEL_BACKEND_PORT;
    else process.env.SENTINEL_BACKEND_PORT = previousPort;
  }
});
