import test from 'node:test';
import assert from 'node:assert/strict';
import { openInboxEvents } from '../src/crypto/inboxEvents.js';
import { inboxDelay, inboxWakeDelay } from '../src/crypto/inboxSchedule.js';

function fixture() {
  const streams = [];
  const timers = new Map();
  let nextId = 0;
  const events = [];
  class Stream {
    constructor(url) {
      this.url = url;
      this.listeners = new Map();
      streams.push(this);
    }
    addEventListener(type, callback) {
      this.listeners.set(type, callback);
    }
    close() {
      this.closed = true;
    }
    emit(type) {
      this.listeners.get(type)?.({ data: '{}' });
    }
  }
  const stop = openInboxEvents({
    conversationId: 'conversation',
    sessionId: 'session',
    onReady: () => events.push('ready'),
    onInbox: () => events.push('inbox'),
    onUnavailable: () => events.push('unavailable'),
    EventSourceClass: Stream,
    setTimer: (fn, delay) => {
      const id = ++nextId;
      timers.set(id, { fn, delay });
      return id;
    },
    clearTimer: (id) => timers.delete(id),
  });
  function fire(delay) {
    const entry = [...timers].find(([, value]) => value.delay === delay);
    assert.ok(entry);
    timers.delete(entry[0]);
    entry[1].fn();
  }
  return { streams, events, timers, stop, fire };
}

test('only ready and inbox events wake the signed inbox; heartbeat has no message effect', () => {
  const f = fixture();
  const [source] = f.streams;
  assert.equal(source.url, '/api/conversations/conversation/events?sessionId=session');
  source.emit('ready');
  source.emit('heartbeat');
  source.emit('message');
  source.emit('inbox');
  assert.deepEqual(f.events, ['ready', 'inbox']);
  f.stop();
  source.emit('inbox');
  assert.equal(source.closed, true);
  assert.equal(f.timers.size, 0);
  assert.deepEqual(f.events, ['ready', 'inbox']);
});

test('connection failure falls back and reconnects with a new source; stale events are ignored', () => {
  const f = fixture();
  const [old] = f.streams;
  old.emit('error');
  assert.equal(old.closed, true);
  assert.deepEqual(f.events, ['unavailable']);
  old.emit('inbox');
  f.fire(15000);
  f.streams[1].emit('ready');
  assert.deepEqual(f.events, ['unavailable', 'ready']);
  f.stop();
  assert.equal(f.timers.size, 0);
});

test('silent stream times out and cleanup cancels scheduled reconnect', () => {
  const f = fixture();
  f.fire(35000);
  assert.deepEqual(f.events, ['unavailable']);
  assert.equal(f.streams[0].closed, true);
  f.stop();
  assert.equal(f.timers.size, 0);
});

test('live safety polling stays independent of pending retry and inbound recovery deadlines', () => {
  const now = 100000;
  assert.equal(inboxDelay({ live: true, rows: [], now }), 30000);
  assert.equal(inboxDelay({ live: false, rows: [], now }), 4000);
  assert.equal(
    inboxDelay({ live: true, rows: [{ status: 'pending', retryAt: now + 5000 }], now }),
    5000,
  );
  assert.equal(inboxDelay({ live: true, rows: [{ status: 'receiving' }], now }), 4000);
  assert.equal(
    inboxDelay({ live: true, rows: [{ status: 'pending', retryAt: now - 1 }], now }),
    2000,
  );
});

test('notification wakeups respect rate-limiting and minimum sync spacing', () => {
  assert.equal(inboxWakeDelay({ lastStarted: 10000, blockedUntil: 0, now: 10500 }), 1500);
  assert.equal(inboxWakeDelay({ lastStarted: 10000, blockedUntil: 70000, now: 12000 }), 58000);
  assert.equal(inboxWakeDelay({ lastStarted: 10000, blockedUntil: 0, now: 12000 }), 0);
});

test('an established stream reconnects promptly, then backs off if reopening fails', () => {
  const f = fixture();
  f.streams[0].emit('ready');
  f.streams[0].emit('error');
  f.fire(2000);
  f.streams[1].emit('error');
  f.fire(15000);
  assert.equal(f.streams.length, 3);
  f.stop();
});

test('account-wide stream uses one endpoint without a conversation identifier', () => {
  let url;
  class Stream {
    constructor(value) {
      url = value;
    }
    addEventListener() {}
    close() {}
  }
  const stop = openInboxEvents({
    sessionId: 'session',
    onReady() {},
    onInbox() {},
    onUnavailable() {},
    EventSourceClass: Stream,
  });
  assert.equal(url, '/api/conversations/events?sessionId=session');
  stop();
});
