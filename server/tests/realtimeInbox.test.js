import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createRealtimeInbox } from '../src/services/realtimeInbox.js';

class Stream extends EventEmitter {
  frames = [];
  set(headers) {
    this.headers = headers;
  }
  flushHeaders() {}
  write(frame) {
    this.frames.push(frame);
    return !this.backpressure;
  }
  end() {
    this.writableEnded = true;
  }
  destroy() {
    this.destroyed = true;
    this.emit('close');
  }
}
const tick = () => new Promise((resolve) => setImmediate(resolve));
function subscribe(
  hub,
  accountId,
  conversationId,
  authorize = async () => true,
  res = new Stream(),
) {
  const accepted = hub.subscribe({
    accountId,
    conversationId,
    res,
    authorize,
    expiresAt: Date.now() + 60000,
  });
  return { accepted, res };
}

test('inbox notifications are recipient and conversation scoped, with no message data', async () => {
  const hub = createRealtimeInbox();
  const a = subscribe(hub, 'alice', 'one').res;
  const b = subscribe(hub, 'bob', 'one').res;
  const other = subscribe(hub, 'bob', 'two').res;
  hub.publish({ recipientAccountId: 'bob', conversationId: 'one', ciphertext: 'never emitted' });
  await tick();
  assert.deepEqual(a.frames, ['event: ready\ndata: {}\n\n']);
  assert.deepEqual(other.frames, a.frames);
  assert.deepEqual(b.frames, [...a.frames, 'event: inbox\ndata: {}\n\n']);
  assert.equal(b.headers['Cache-Control'], 'no-store, no-cache, no-transform');
  for (const res of [a, b, other]) res.emit('close');
});

test('revoked or failed authorization closes the stream without emitting an inbox hint', async () => {
  const hub = createRealtimeInbox();
  const denied = subscribe(hub, 'bob', 'one', async () => false).res;
  const failed = subscribe(hub, 'bob', 'one', async () => {
    throw Error('revoked');
  }).res;
  hub.publish({ recipientAccountId: 'bob', conversationId: 'one' });
  await tick();
  for (const res of [denied, failed]) {
    assert.equal(res.writableEnded, true);
    assert.equal(res.frames.length, 1);
  }
});

test('connection limits, disconnect cleanup and slow client isolation', async () => {
  const hub = createRealtimeInbox({ maxConnections: 2, maxPerAccount: 1 });
  const a = subscribe(hub, 'a', 'one').res;
  assert.equal(subscribe(hub, 'a', 'two').accepted, false);
  const b = subscribe(hub, 'b', 'one').res;
  assert.equal(subscribe(hub, 'c', 'one').accepted, false);
  a.emit('close');
  const c = subscribe(hub, 'c', 'one').res;
  b.backpressure = true;
  hub.publish({ recipientAccountId: 'b', conversationId: 'one' });
  await tick();
  assert.equal(b.destroyed, true);
  const d = subscribe(hub, 'd', 'one');
  assert.equal(d.accepted, true);
  c.emit('close');
  d.res.emit('close');
});

test('concurrent hints coalesce and disconnect during authorization prevents late writes', async () => {
  const hub = createRealtimeInbox();
  let complete;
  let checks = 0;
  const { res } = subscribe(hub, 'a', 'one', () => {
    checks++;
    return new Promise((resolve) => {
      complete = resolve;
    });
  });
  hub.publish({ recipientAccountId: 'a', conversationId: 'one' });
  hub.publish({ recipientAccountId: 'a', conversationId: 'one' });
  assert.equal(checks, 1);
  res.emit('close');
  complete(true);
  await tick();
  assert.equal(res.frames.length, 1);
});

test('heartbeats are empty and stream lifetime releases capacity', async () => {
  const hub = createRealtimeInbox({ maxConnections: 1, heartbeatMs: 5, lifetimeMs: 30 });
  const { res } = subscribe(hub, 'a', 'one');
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.ok(res.frames.includes('event: heartbeat\ndata: {}\n\n'));
  assert.equal(res.writableEnded, true);
  const next = subscribe(hub, 'b', 'one');
  assert.equal(next.accepted, true);
  next.res.emit('close');
});

test('shutdown closes live streams and rejects new subscriptions', () => {
  const hub = createRealtimeInbox();
  const { res } = subscribe(hub, 'a', 'one');
  hub.closeAll();
  assert.equal(res.writableEnded, true);
  assert.equal(subscribe(hub, 'b', 'one').accepted, false);
});

test('one account stream wakes across conversations without revealing conversation identifiers', async () => {
  const hub = createRealtimeInbox();
  const account = subscribe(hub, 'bob', null).res;
  const other = subscribe(hub, 'alice', null).res;
  hub.publish({ recipientAccountId: 'bob', conversationId: 'one' });
  await tick();
  hub.publish({ recipientAccountId: 'bob', conversationId: 'two' });
  await tick();
  assert.deepEqual(account.frames, [
    'event: ready\ndata: {}\n\n',
    'event: inbox\ndata: {}\n\n',
    'event: inbox\ndata: {}\n\n',
  ]);
  assert.equal(other.frames.length, 1);
  account.emit('close');
  other.emit('close');
});
