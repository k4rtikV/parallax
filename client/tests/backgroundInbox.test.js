import test from 'node:test';
import assert from 'node:assert/strict';
import { createInboxSignal, startBackgroundInbox } from '../src/crypto/backgroundInbox.js';
import { unreadCount, markDisplayedRead } from '../src/crypto/unreadHistory.js';

const conversation = (id) => ({ id, peer: { id: 'peer-' + id, username: '_peer' } });
const flush = () => new Promise((resolve) => setImmediate(resolve));

function fixture({
  pages = [{ conversations: [conversation('active'), conversation('other')], nextCursor: null }],
} = {}) {
  const channel = createInboxSignal();
  let now = 10000;
  let id = 0;
  const timers = new Map(),
    reads = [],
    syncs = [],
    badges = [],
    found = [],
    errors = [];
  const foreground = { activeId: 'active', paused: false };
  const messages = {
    busy: () => false,
    async pendingConversations({ after }) {
      reads.push(after);
      return pages[Math.min(reads.length - 1, pages.length - 1)];
    },
    async sync({ conversation }) {
      syncs.push(conversation.id);
      return { more: false };
    },
    async unreadCount() {
      return 1;
    },
  };
  const worker = startBackgroundInbox({
    messages,
    channel,
    getForeground: () => foreground,
    onFound: (page) => found.push(...page),
    onUnread: (...value) => badges.push(value),
    onError: (error) => errors.push(error),
    now: () => now,
    online: () => true,
    setTimer: (fn, delay) => {
      timers.set(++id, { fn, at: now + delay });
      return id;
    },
    clearTimer: (key) => timers.delete(key),
  });
  async function step() {
    const entry = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
    assert.ok(entry, 'a background timer was scheduled');
    timers.delete(entry[0]);
    now = entry[1].at;
    entry[1].fn();
    await flush();
  }
  return {
    channel,
    foreground,
    messages,
    worker,
    timers,
    reads,
    syncs,
    badges,
    found,
    errors,
    step,
    now: () => now,
  };
}

test('one paged background worker discovers conversations and skips the foreground inbox', async () => {
  const f = fixture();
  await f.step();
  assert.deepEqual(f.reads, [null]);
  assert.deepEqual(f.syncs, ['other']);
  assert.deepEqual(f.badges, [['other', 1]]);
  assert.deepEqual(
    f.found.map((item) => item.id),
    ['active', 'other'],
  );
  f.worker.stop();
  assert.equal(f.timers.size, 0);
});

test('foreground holds prevent background operations and rapid notifications coalesce', async () => {
  const f = fixture();
  const release = f.channel.hold();
  await f.step();
  assert.deepEqual(f.reads, []);
  release();
  f.channel.notify(true);
  f.channel.notify();
  f.channel.notify();
  assert.equal(f.timers.size, 1);
  await f.step();
  assert.deepEqual(f.reads, [null]);
  assert.deepEqual(f.syncs, ['other']);
  f.worker.stop();
});

test('cursor advances even when a conversation fails and unread is still refreshed after an ACK failure', async () => {
  const f = fixture({
    pages: [
      { conversations: [conversation('broken')], nextCursor: 'broken' },
      { conversations: [conversation('later')], nextCursor: null },
    ],
  });
  f.messages.sync = async ({ conversation }) => {
    f.syncs.push(conversation.id);
    if (conversation.id === 'broken') throw Error('lost ACK');
    return { more: false };
  };
  await f.step();
  await f.step();
  assert.deepEqual(f.reads, [null, 'broken']);
  assert.deepEqual(f.syncs, ['broken', 'later']);
  assert.deepEqual(f.badges, [
    ['broken', 1],
    ['later', 1],
  ]);
  f.worker.stop();
});

test('stopping during an asynchronous background receive suppresses callbacks and future polls', async () => {
  const f = fixture();
  let resolve;
  f.messages.sync = () =>
    new Promise((done) => {
      resolve = done;
    });
  await f.step();
  f.worker.stop();
  resolve({ more: false });
  await flush();
  assert.deepEqual(f.badges, []);
  assert.equal(f.timers.size, 0);
});

test('unread state excludes outgoing, failed and legacy records', () => {
  const rows = [
    { id: 'new', direction: 'in', status: 'received', unread: true },
    { id: 'old', direction: 'in', status: 'received' },
    { id: 'failed', direction: 'in', status: 'failed', unread: true },
    { id: 'sent', direction: 'out', status: 'sent', unread: true },
  ];
  assert.equal(unreadCount(rows), 1);
  assert.equal(markDisplayedRead(rows, ['old', 'failed']), false);
  assert.equal(markDisplayedRead(rows, ['new']), true);
  assert.equal(unreadCount(rows), 0);
});

test('rate-limit backoff cannot be shortened by repeated live hints', async () => {
  const f = fixture();
  f.messages.pendingConversations = async () => {
    throw Object.assign(new Error('rate limited'), {
      code: 'CONVERSATION_RATE_LIMITED',
      status: 429,
      retryAfterMs: 60000,
    });
  };
  await f.step();
  const deadline = f.now() + 60000;
  f.channel.notify(true);
  f.channel.notify();
  assert.equal(f.timers.size, 1);
  assert.equal([...f.timers.values()][0].at, deadline);
  f.worker.stop();
});

test('security-panel operations have priority over background receive', async () => {
  const f = fixture();
  f.foreground.paused = true;
  await f.step();
  assert.deepEqual(f.reads, []);
  f.foreground.paused = false;
  f.channel.notify();
  await f.step();
  assert.deepEqual(f.reads, [null]);
  f.worker.stop();
});

test('a former background receive does not overwrite the active conversation unread count', async () => {
  const f = fixture();
  let resolve;
  f.messages.unreadCount = () =>
    new Promise((done) => {
      resolve = done;
    });
  await f.step();
  f.foreground.activeId = 'other';
  resolve(1);
  await flush();
  assert.deepEqual(f.badges, []);
  f.worker.stop();
});
