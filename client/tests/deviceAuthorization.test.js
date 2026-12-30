import test from 'node:test';
import assert from 'node:assert/strict';
import { messagingAccess } from '../src/crypto/accountDeviceTrust.js';
import { maintainCryptoKeys } from '../src/crypto/cryptoMaintenance.js';
import { openInboxEvents } from '../src/crypto/inboxEvents.js';

const accountId = 'a'.repeat(24);
const deviceId = 'A'.repeat(32);
const userId = '@' + accountId + ':parallax.invalid';
const identity = {
  accountId,
  deviceId,
  userId,
  keys: { ed25519: 'A'.repeat(43), curve25519: 'B'.repeat(43) },
};
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const data = {
  trust: { enforced: true, state: 'initialized', authorized: [deviceId] },
  devices: [{ deviceId, matrixUserId: userId, status: 'pending', keys: identity.keys }],
};
test('client gates delivery separately from an unlocked authorization lease', () => {
  const lease = { identity, maintenance: { enforced: true, publicationAllowed: true } };
  assert.equal(messagingAccess({ identity }, null).allowed, true);
  assert.equal(messagingAccess(null, { data }).allowed, false);
  assert.equal(messagingAccess(lease, null).allowed, false);
  assert.equal(messagingAccess(lease, { data }).allowed, true);
  assert.equal(
    messagingAccess(
      { ...lease, maintenance: { enforced: true, publicationAllowed: false } },
      { data },
    ).reason,
    'reunlock',
  );
  assert.equal(
    messagingAccess(lease, { data: { ...data, trust: { ...data.trust, authorized: [] } } }).allowed,
    false,
  );
  assert.equal(
    messagingAccess(lease, {
      data: { ...data, devices: [{ ...data.devices[0], status: 'retired' }] },
    }).allowed,
    false,
  );
});
test('proof-only unlock signs null without synchronizing or publishing SDK inventory', async () => {
  const inventory = {
    revision: 0,
    availableOneTimeKeys: 50,
    fallbackKeyId: 'signed_curve25519:fallback1',
    fallbackUsed: false,
    totalRecordedKeys: 51,
  };
  let signed = 0,
    calls = 0;
  const result = await maintainCryptoKeys({
    identity,
    sessionId,
    sdk: {},
    machine: {
      async outgoingRequests() {
        assert.fail('must not access publication requests');
      },
      async receiveSyncChanges() {
        assert.fail('must not synchronize');
      },
      async sign(message) {
        signed++;
        assert.ok(message.includes('null'));
        return {
          asJSON: () => JSON.stringify({ [userId]: { ['ed25519:' + deviceId]: 'A'.repeat(86) } }),
        };
      },
    },
    request: async (path, body) => {
      calls++;
      if (path.endsWith('/challenge'))
        return { nonce: 'A'.repeat(43), inventory, enforced: true, publicationAllowed: false };
      assert.equal(body.upload, 'null');
      return { inventory, one_time_key_counts: { signed_curve25519: 50 } };
    },
  });
  assert.equal(result.publicationAllowed, false);
  assert.equal(result.proofVerified, true);
  assert.equal(result.uploadedKeys, false);
  assert.equal(calls, 2);
  assert.equal(signed, 1);
});
test('signed event stream obtains a fresh proof for each reconnect and stops cleanly', async () => {
  const streams = [],
    timers = new Map();
  let proofs = 0,
    id = 0;
  class Stream {
    constructor(url) {
      this.url = url;
      this.listeners = {};
      streams.push(this);
    }
    addEventListener(name, fn) {
      this.listeners[name] = fn;
    }
    close() {
      this.closed = true;
    }
  }
  const stop = openInboxEvents({
    sessionId,
    getProof: async () => ({ deviceId, issuedAt: ++proofs, signature: 'A'.repeat(86) }),
    EventSourceClass: Stream,
    onReady() {},
    onInbox() {},
    onUnavailable() {},
    setTimer(fn, delay) {
      timers.set(++id, { fn, delay });
      return id;
    },
    clearTimer(key) {
      timers.delete(key);
    },
  });
  await new Promise(setImmediate);
  assert.equal(new URL(streams[0].url, 'http://localhost').searchParams.get('issuedAt'), '1');
  streams[0].listeners.error();
  const [key, timer] = [...timers].find(([, t]) => t.delay === 15000);
  timers.delete(key);
  timer.fn();
  await new Promise(setImmediate);
  assert.equal(new URL(streams[1].url, 'http://localhost').searchParams.get('issuedAt'), '2');
  stop();
  assert.equal(streams[1].closed, true);
  assert.equal(timers.size, 0);
});
