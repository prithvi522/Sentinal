const MAX_RECONNECT_DELAY_MS = 30_000;

function websocketUrl(ticket) {
  const configuredBase = import.meta.env?.VITE_WS_BASE_URL;
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
  let url;
  if (configuredBase?.startsWith('ws://') || configuredBase?.startsWith('wss://')) {
    url = new URL(configuredBase);
  } else {
    const path = configuredBase
      ? (configuredBase.startsWith('/') ? configuredBase : `/${configuredBase}`)
      : '/api/v1/ws/alerts';
    url = new URL(`${scheme}://${window.location.host}${path}`);
  }
  url.searchParams.set('ticket', ticket);
  return url.toString();
}

async function requestWebSocketTicket() {
  const { api } = await import('./api.js');
  const { data } = await api.post('/ws/ticket');
  return data;
}

export async function createTicketedWebSocket(path) {
  const { ticket } = await requestWebSocketTicket();
  const configuredBase = import.meta.env?.VITE_WS_BASE_URL;
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = configuredBase?.startsWith('ws://') || configuredBase?.startsWith('wss://')
    ? new URL(configuredBase)
    : new URL(`${scheme}//${window.location.host}${path}`);
  if (configuredBase?.startsWith('ws://') || configuredBase?.startsWith('wss://')) url.pathname = path;
  url.search = '';
  url.searchParams.set('ticket', ticket);
  return new WebSocket(url.toString());
}

export class AlertsSocketManager {
  constructor({
    getTicket = requestWebSocketTicket,
    WebSocketImpl = globalThis.WebSocket,
    makeUrl = websocketUrl,
    setTimer = (callback, delay) => window.setTimeout(callback, delay),
    clearTimer = (timer) => window.clearTimeout(timer),
    requestFrame = (callback) => (window.requestAnimationFrame
      ? window.requestAnimationFrame(callback)
      : window.setTimeout(callback, 0)),
    cancelFrame = (handle) => (window.cancelAnimationFrame
      ? window.cancelAnimationFrame(handle)
      : window.clearTimeout(handle)),
    enqueueMicrotask = (callback) => queueMicrotask(callback),
  } = {}) {
    this.getTicket = getTicket;
    this.WebSocketImpl = WebSocketImpl;
    this.makeUrl = makeUrl;
    this.setTimer = setTimer;
    this.clearTimer = clearTimer;
    this.requestFrame = requestFrame;
    this.cancelFrame = cancelFrame;
    this.enqueueMicrotask = enqueueMicrotask;
    this.subscribers = new Map();
    this.nextSubscriberId = 1;
    this.socket = null;
    this.connecting = false;
    this.connectingGeneration = null;
    this.generation = 0;
    this.retryAttempt = 0;
    this.retryTimer = null;
    this.pendingMessages = [];
    this.flushHandle = 0;
    this.state = 'DISCONNECTED';
  }

  subscribe(onMessage, onStatus) {
    const wasEmpty = this.subscribers.size === 0;
    const id = this.nextSubscriberId++;
    this.subscribers.set(id, { onMessage, onStatus });
    this.notifyStatusTo(id);
    if (wasEmpty) {
      if (this.state === 'AUTHENTICATION_REQUIRED' || this.state === 'ERROR') {
        this.retryAttempt = 0;
        this.setState('CONNECTING');
      }
      if (this.state === 'DISCONNECTED') this.setState('CONNECTING');
      void this.connect();
    }

    let released = false;
    const safeClose = () => {
      if (released) return;
      released = true;
      this.unsubscribe(id);
    };
    return { safeClose, close: safeClose };
  }

  getStatus() {
    return this.state;
  }

  setState(state) {
    if (this.state === state) return;
    this.state = state;
    for (const { onStatus } of this.subscribers.values()) {
      try { onStatus?.(state); } catch { /* One listener cannot break the shared connection. */ }
    }
  }

  notifyStatusTo(id) {
    const subscriber = this.subscribers.get(id);
    try { subscriber?.onStatus?.(this.state); } catch { /* Ignore consumer callback errors. */ }
  }

  unsubscribe(id) {
    this.subscribers.delete(id);
    if (this.subscribers.size) return;

    // React StrictMode performs a setup/cleanup/setup cycle in development.
    // Deferring last-subscriber teardown to a microtask lets the replacement
    // subscription reuse the connection instead of aborting its handshake.
    this.enqueueMicrotask(() => {
      if (this.subscribers.size) return;
      this.generation += 1;
      if (this.retryTimer !== null) {
        this.clearTimer(this.retryTimer);
        this.retryTimer = null;
      }
      const socket = this.socket;
      this.socket = null;
      if (socket && (socket.readyState === this.WebSocketImpl.CONNECTING || socket.readyState === this.WebSocketImpl.OPEN)) {
        socket.close(1000, 'No alert subscribers');
      }
      this.connecting = false;
      this.connectingGeneration = null;
      this.retryAttempt = 0;
      this.pendingMessages = [];
      if (this.flushHandle) {
        this.cancelFrame(this.flushHandle);
        this.flushHandle = 0;
      }
      this.setState('DISCONNECTED');
    });
  }

  async connect() {
    if (!this.subscribers.size || this.socket || this.connecting || this.retryTimer !== null) return;
    const generation = this.generation;
    this.connecting = true;
    this.connectingGeneration = generation;
    this.setState(this.retryAttempt ? 'RECONNECTING' : 'CONNECTING');
    try {
      const ticketResponse = await this.getTicket();
      if (generation !== this.generation || !this.subscribers.size) return;
      const ticket = ticketResponse?.ticket;
      if (typeof ticket !== 'string' || !ticket) throw new Error('The authenticated API returned no WebSocket ticket.');
      const socket = new this.WebSocketImpl(this.makeUrl(ticket));
      this.socket = socket;
      socket.onopen = () => {
        if (this.socket !== socket || generation !== this.generation) return;
        this.retryAttempt = 0;
        this.setState('CONNECTED');
        socket.send('subscribe');
      };
      socket.onmessage = (event) => {
        if (this.socket !== socket || generation !== this.generation) return;
        try {
          this.pendingMessages.push(JSON.parse(event.data));
        } catch {
          this.pendingMessages.push({ channel: 'raw', payload: event.data });
        }
        if (!this.flushHandle) this.flushHandle = this.requestFrame(() => this.flushMessages());
      };
      socket.onerror = () => {
        if (this.socket === socket && generation === this.generation) this.setState('ERROR');
      };
      socket.onclose = (event) => {
        if (this.socket !== socket || generation !== this.generation) return;
        this.socket = null;
        if (!this.subscribers.size) {
          this.setState('DISCONNECTED');
        } else if (event?.code === 1008) {
          this.setState('AUTHENTICATION_REQUIRED');
        } else {
          this.scheduleReconnect();
        }
      };
    } catch (error) {
      if (generation !== this.generation || !this.subscribers.size) return;
      const statusCode = error?.response?.status;
      if (statusCode === 401 || statusCode === 403) {
        this.setState('AUTHENTICATION_REQUIRED');
      } else {
        this.setState('ERROR');
        this.scheduleReconnect();
      }
    } finally {
      if (this.connectingGeneration === generation) {
        this.connecting = false;
        this.connectingGeneration = null;
      }
      if (generation !== this.generation && this.subscribers.size && !this.socket && this.retryTimer === null) {
        this.enqueueMicrotask(() => { void this.connect(); });
      }
    }
  }

  scheduleReconnect() {
    if (!this.subscribers.size || this.retryTimer !== null) return;
    const delay = Math.min(1000 * (2 ** this.retryAttempt), MAX_RECONNECT_DELAY_MS);
    this.retryAttempt += 1;
    this.setState('RECONNECTING');
    this.retryTimer = this.setTimer(() => {
      this.retryTimer = null;
      void this.connect();
    }, delay);
  }

  flushMessages() {
    this.flushHandle = 0;
    if (!this.subscribers.size) {
      this.pendingMessages = [];
      return;
    }
    const batch = this.pendingMessages;
    this.pendingMessages = [];
    for (const message of batch) {
      for (const { onMessage } of this.subscribers.values()) {
        try { onMessage?.(message); } catch { /* Isolate subscriber callback errors. */ }
      }
    }
  }
}

export const alertsSocketManager = new AlertsSocketManager();

export function createAlertsSocket(onMessage, onStatus) {
  return alertsSocketManager.subscribe(onMessage, onStatus);
}

export function getAlertsSocketStatus() {
  return alertsSocketManager.getStatus();
}
