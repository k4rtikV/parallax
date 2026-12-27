import test from 'node:test';
import assert from 'node:assert/strict';
import { createInboxSignal } from '../src/crypto/backgroundInbox.js';
import { startBackgroundOutbox } from '../src/crypto/backgroundOutbox.js';

const item = (id, retryAt = 10000) => ({
  conversation: { id, peer: { id: 'peer-' + id, username: '_peer' } },
  messageId: 'message-' + id,
  retryAt,
});
const flush = () => new Promise((resolve) => setImmediate(resolve));

function fixture(pages = [{ pending: [item('active'), item('other')], nextCursor: null }]) {
  let now = 10000;
  let id = 0;
  let connected = true;
  const channel = createInboxSignal();
  const foreground = { activeId: 'active', paused: false };
  const timers = new Map();
  const reads = [];
  const retries = [];
  const errors = [];
  const scanErrors = [];
  const messages = {
    busy: () => false,
    async pendingOutbound({ after }) {
      reads.push(after);
      return pages[Math.min(reads.length - 1, pages.length - 1)];
    },
    async retry(args) {
      retries.push(args);
      return [];
    },
  };
  const worker = startBackgroundOutbox({
    channel,
    messages,
    getForeground: () => foreground,
    onError: (error) => errors.push(error),
    onScanError: (error) => scanErrors.push(error),
    online: () => connected,
    now: () => now,
    setTimer(fn, delay) {
      timers.set(++id, { fn, at: now + delay });
      return id;
    },
    clearTimer: (key) => timers.delete(key),
  });
  async function step() {
    const entry = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
    assert.ok(entry, 'a worker timer was scheduled');
    timers.delete(entry[0]);
    now = entry[1].at;
    entry[1].fn();
    await flush();
  }
  return {
    worker,
    messages,
    channel,
    foreground,
    timers,
    reads,
    retries,
    errors,
    scanErrors,
    step,
    now: () => now,
    setOnline: (value) => {
      connected = value;
    },
  };
}

test('background retries only other conversations and delegates the durable ID and budget', async () => {
  const f = fixture();
  await f.step();
  assert.deepEqual(f.reads, [null]);
  assert.equal(f.retries.length, 1);
  assert.equal(f.retries[0].conversation.id, 'other');
  assert.equal(f.retries[0].expectedMessageId, 'message-other');
  assert.equal(f.retries[0].automatic, true);
  f.worker.stop();
  assert.equal(f.timers.size, 0);
});

test('future retries wait for their durable deadline even after repeated wakeups', async () => {
  const f = fixture([{ pending: [item('other', 19000)], nextCursor: null }]);
  await f.step();
  assert.equal(f.retries.length, 0);
  assert.equal([...f.timers.values()][0].at, 19000);
  f.channel.notifyOutbox();
  await f.step();
  assert.equal(f.now(), 14000);
  assert.equal(f.retries.length, 0);
  await f.step();
  assert.equal(f.now(), 19000);
  assert.equal(f.retries.length, 1);
  f.worker.stop();
});

test('foreground owns its retry until navigation and a local wake', async () => {
  const f = fixture([{ pending: [item('active')], nextCursor: null }]);
  await f.step();
  assert.equal(f.retries.length, 0);
  f.foreground.activeId = null;
  f.channel.notifyOutbox();
  await f.step();
  assert.equal(f.retries.length, 1);
  f.worker.stop();
});

test('foreground operations and the security panel pause background work', async () => {
  const f = fixture();
  const release = f.channel.hold();
  await f.step();
  assert.equal(f.reads.length, 0);
  release();
  f.foreground.paused = true;
  await f.step();
  assert.equal(f.reads.length, 0);
  f.foreground.paused = false;
  await f.step();
  assert.equal(f.retries.length, 1);
  f.worker.stop();
});

test('one retry per step and cursor advances after unsuccessful other-conversation retry', async () => {
  const f = fixture([
    { pending: [item('a'), item('b')], nextCursor: 'b' },
    { pending: [item('c')], nextCursor: null },
  ]);
  f.messages.retry = async (args) => {
    f.retries.push(args);
    if (args.conversation.id === 'a') throw new Error('untrusted');
    return [];
  };
  await f.step();
  assert.deepEqual(
    f.retries.map((args) => args.conversation.id),
    ['a'],
  );
  await f.step();
  await f.step();
  assert.deepEqual(
    f.retries.map((args) => args.conversation.id),
    ['a', 'b', 'c'],
  );
  assert.deepEqual(f.reads, [null, 'b']);
  assert.equal(f.errors.length, 1);
  f.worker.stop();
});

test('rate-limited retries honor backoff even if navigation requests a wake', async () => {
  const f = fixture();
  f.messages.retry = async () => {
    throw Object.assign(new Error('limited'), {
      code: 'CONVERSATION_RATE_LIMITED',
      status: 429,
      retryAfterMs: 90000,
    });
  };
  await f.step();
  f.channel.notifyOutbox();
  f.channel.notifyOutbox();
  assert.equal([...f.timers.values()][0].at, 100000);
  f.worker.stop();
});

test('offline worker waits for reconnect and stop suppresses late callbacks', async () => {
  const f = fixture();
  f.setOnline(false);
  await f.step();
  assert.deepEqual(f.reads, []);
  assert.equal(f.timers.size, 0);
  f.setOnline(true);
  let resolve;
  f.messages.pendingOutbound = () =>
    new Promise((done) => {
      resolve = done;
    });
  f.worker.wake();
  await f.step();
  f.worker.stop();
  resolve({ pending: [item('other')], nextCursor: null });
  await flush();
  assert.deepEqual(f.retries, []);
  assert.equal(f.timers.size, 0);
  assert.deepEqual(f.scanErrors, []);
});

test('a damaged local history does not prevent other due deliveries', async () => {
  const f = fixture([{ pending: [item('other')], nextCursor: null, unavailable: true }]);
  await f.step();
  assert.equal(f.retries.length, 1);
  assert.deepEqual(f.scanErrors, [true]);
  f.worker.stop();
});

test('selection and lock are checked again after a local history scan', async () => {
  const f = fixture();
  let resolve;
  f.messages.pendingOutbound = () =>
    new Promise((done) => {
      resolve = done;
    });
  await f.step();
  f.foreground.activeId = 'other';
  resolve({ pending: [item('other')], nextCursor: null });
  await flush();
  assert.equal(f.retries.length, 0);
  f.worker.stop();
});
