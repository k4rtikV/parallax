import test from 'node:test';
import assert from 'node:assert/strict';
import { createEncryptedMessaging } from '../src/crypto/encryptedMessaging.js';
import { openEncryptedHistory } from '../src/crypto/encryptedHistory.js';

const key = (byte) => Buffer.alloc(32, byte).toString('base64').replace(/=+$/, '');
const identity = {
  accountId: 'a'.repeat(24),
  deviceId: 'A'.repeat(32),
  keys: { ed25519: key(1), curve25519: key(2) },
};
const conversation = {
  id: 'c'.repeat(24),
  peer: { id: 'b'.repeat(24), username: '_peer' },
};
const devices = ['B', 'C', 'D'].map((char, i) => ({
  deviceId: char.repeat(32),
  signingKey: key(i + 3),
  agreementKey: key(i + 6),
}));
const text = 'A durable private message';
const createdAt = '2026-12-18T08:36:00.000Z';

function fixture() {
  const state = {
    rows: [],
    directory: devices.slice(0, 2),
    untrusted: new Set(),
    prepared: [],
    encrypted: [],
    sent: [],
    records: new Map(),
    writes: 0,
  };
  const history = {
    async read() {
      return structuredClone(state.rows);
    },
    async write(_id, rows) {
      state.writes++;
      if (state.failWrite?.(rows)) throw new Error('simulated write failure');
      state.rows = structuredClone(rows);
    },
  };
  function make(store = history) {
    return createEncryptedMessaging({
      identity,
      sessionId: crypto.randomUUID(),
      history: store,
      run: (operation, signal = new AbortController().signal) => operation(signal),
      busy: () => false,
      checkIdentity: async () => {},
      verifiedDirectory: async () => state.directory,
      prepareDevice: async ({ device }) => {
        const [pending] = await store.read(conversation.id);
        assert.equal(pending.status, 'pending');
        assert.ok(pending.plannedTargets.some((item) => item.deviceId === device.deviceId));
        state.prepared.push(device.deviceId);
        if (state.failPrepare === device.deviceId) throw new Error('simulated prepare failure');
      },
      sdk: {
        UserId: class {},
        DeviceId: class {
          constructor(value) {
            this.value = value;
          }
        },
      },
      machine: {
        async getDevice(_user, id) {
          const device = state.directory.find((item) => item.deviceId === id.value);
          if (!device) return undefined;
          return {
            isDeleted: () => false,
            isBlacklisted: () => false,
            isLocallyTrusted: () => !state.untrusted.has(id.value),
            ed25519Key: { toBase64: () => device.signingKey },
            curve25519Key: { toBase64: () => device.agreementKey },
            async encryptToDeviceEvent(_type, content) {
              const pending = (await store.read(conversation.id))[0];
              assert.equal(pending.messageId, content.messageId);
              assert.equal(pending.text, content.text);
              state.encrypted.push(content);
              state.onEncrypt?.(device);
              return JSON.stringify({
                algorithm: 'm.olm.v1.curve25519-aes-sha2',
                sender_key: identity.keys.curve25519,
                ciphertext: {
                  [device.agreementKey]: {
                    body: Buffer.alloc(64, state.encrypted.length).toString('base64'),
                    type: 0,
                  },
                },
              });
            },
          };
        },
      },
      // Signatures and ciphertext are test doubles. Real Olm/HTTP coverage lives in
      // encryptedMessaging.test.js.
      sign: async () => Buffer.alloc(64, 1).toString('base64').replace(/=+$/, ''),
      transport: {
        async send({ messageId, targets }) {
          const pending = (await store.read(conversation.id))[0];
          assert.equal(pending.status, 'pending');
          assert.equal(pending.messageId, messageId);
          assert.deepEqual(pending.targets, targets);
          assert.equal(targets.length, pending.plannedTargets?.length ?? targets.length);
          const request = structuredClone({ messageId, targets });
          state.sent.push(request);
          if (state.records.has(messageId)) {
            assert.deepEqual(state.records.get(messageId), request);
          } else {
            state.records.set(messageId, request);
          }
          if (state.loseResponse) throw new Error('simulated lost response');
          state.onSend?.();
          return createdAt;
        },
      },
    });
  }
  return { state, history, make };
}
const send = (messaging, signal) => messaging.send({ conversation, text, signal });
const retry = (messaging) => messaging.retry({ conversation });

test('journal precedes session preparation and complete fan-out is sent once', async () => {
  const { state, make } = fixture();
  const rows = await send(make());
  assert.equal(state.writes, 4);
  assert.equal(state.records.size, 1);
  assert.equal(state.encrypted.length, 2);
  assert.equal(rows[0].status, 'sent');
  assert.equal(rows[0].createdAt, createdAt);
  assert.equal(Object.hasOwn(state.rows[0], 'targets'), false);
  assert.equal(Object.hasOwn(state.rows[0], 'plannedTargets'), false);
});

test('initial journal failure performs no session claim, encryption or send', async () => {
  const { state, make } = fixture();
  state.failWrite = () => true;
  await assert.rejects(send(make()), /write failure/);
  assert.deepEqual(state.rows, []);
  assert.deepEqual(state.prepared, []);
  assert.deepEqual(state.encrypted, []);
  assert.deepEqual(state.sent, []);
});

test('partial retry reuses committed envelopes and excludes new devices', async () => {
  const { state, make } = fixture();
  state.failPrepare = devices[1].deviceId;
  await assert.rejects(send(make()), /prepare failure/);
  const original = structuredClone(state.rows[0]);
  assert.equal(original.targets.length, 1);
  assert.equal(state.sent.length, 0);
  await assert.rejects(send(make()), /Retry the pending message/);
  state.failPrepare = null;
  state.directory = devices;
  const rows = await retry(make());
  assert.equal(rows[0].messageId, original.messageId);
  assert.equal(rows[0].status, 'sent');
  assert.deepEqual(state.sent[0].targets[0], original.targets[0]);
  assert.deepEqual(state.encrypted.map((item) => item.recipientDeviceId), [
    devices[0].deviceId,
    devices[1].deviceId,
  ]);
});

test('failed target write blocks delivery and retries only the missing envelope', async () => {
  const { state, make } = fixture();
  state.failWrite = (rows) => rows[0].targets?.length === 2;
  await assert.rejects(send(make()), /write failure/);
  const original = structuredClone(state.rows[0]);
  assert.equal(original.targets.length, 1);
  assert.equal(state.sent.length, 0);
  state.failWrite = null;
  await retry(make());
  assert.deepEqual(state.sent[0].targets[0], original.targets[0]);
  assert.equal(state.sent[0].messageId, original.messageId);
  assert.deepEqual(state.encrypted.map((item) => item.recipientDeviceId), [
    devices[0].deviceId,
    devices[1].deviceId,
    devices[1].deviceId,
  ]);
});

test('cancellation after encryption checkpoints the envelope before stopping', async () => {
  const { state, make } = fixture();
  const controller = new AbortController();
  state.onEncrypt = () => controller.abort();
  await assert.rejects(send(make(), controller.signal), { name: 'AbortError' });
  assert.equal(state.rows[0].targets.length, 1);
  assert.equal(state.sent.length, 0);
  state.onEncrypt = null;
  await retry(make());
  assert.equal(state.encrypted.length, 2);
});

test('lost response retries exact signed envelopes, with the original ID', async () => {
  const { state, make } = fixture();
  state.loseResponse = true;
  await assert.rejects(send(make()), /lost response/);
  assert.equal(state.rows[0].status, 'pending');
  state.loseResponse = false;
  const result = await retry(make());
  assert.equal(result[0].status, 'sent');
  assert.equal(state.records.size, 1);
  assert.deepEqual(state.sent[0], state.sent[1]);
  assert.equal(state.encrypted.length, 2);
});

test('failure to mark accepted message sent retains identical durable outbox', async () => {
  const { state, make } = fixture();
  state.failWrite = (rows) => rows[0].status === 'sent';
  await assert.rejects(send(make()), /write failure/);
  assert.equal(state.rows[0].status, 'pending');
  state.failWrite = null;
  await retry(make());
  assert.equal(state.records.size, 1);
  assert.deepEqual(state.sent[0], state.sent[1]);
  assert.equal(state.encrypted.length, 2);
});

test('cancellation after server acceptance still commits sent status', async () => {
  const { state, make } = fixture();
  const controller = new AbortController();
  state.onSend = () => controller.abort();
  await send(make(), controller.signal);
  assert.equal(state.rows[0].status, 'sent');
});

test('retry blocks if any planned device changes keys, disappears or loses SDK trust', async () => {
  const { state, make } = fixture();
  state.failPrepare = devices[1].deviceId;
  await assert.rejects(send(make()), /prepare failure/);
  state.failPrepare = null;
  state.directory = [devices[0], { ...devices[1], agreementKey: key(9) }];
  await assert.rejects(retry(make()), /no longer verified/);
  state.directory = [devices[1]];
  await assert.rejects(retry(make()), /no longer verified/);
  state.directory = devices.slice(0, 2);
  state.untrusted.add(devices[0].deviceId);
  await assert.rejects(retry(make()), /not trusted/);
  assert.equal(state.sent.length, 0);
  assert.equal(state.encrypted.length, 1);
});

test('legacy complete pending records retry without new encryption', async () => {
  const { state, make } = fixture();
  state.loseResponse = true;
  await assert.rejects(send(make()), /lost response/);
  delete state.rows[0].plannedTargets;
  state.loseResponse = false;
  await retry(make());
  assert.deepEqual(state.sent[0], state.sent[1]);
  assert.equal(state.encrypted.length, 2);
});

test('empty legacy and malformed partial records are rejected before delivery', async () => {
  const { state, make } = fixture();
  state.failPrepare = devices[1].deviceId;
  await assert.rejects(send(make()), /prepare failure/);
  const original = structuredClone(state.rows[0]);
  delete state.rows[0].plannedTargets;
  state.rows[0].targets = [];
  await assert.rejects(retry(make()), /saved pending message is invalid/);
  state.rows[0] = structuredClone(original);
  state.rows[0].plannedTargets.push(devices[0]);
  await assert.rejects(retry(make()), /saved pending message is invalid/);
  state.rows[0] = original;
  state.rows[0].targets[0].signingKey = key(12);
  await assert.rejects(retry(make()), /saved pending message is invalid/);
  assert.equal(state.sent.length, 0);
  assert.equal(state.encrypted.length, 1);
});

test('a partially prepared message survives reopening real encrypted history', async () => {
  const { state, make } = fixture();
  const map = new Map([['salt', Buffer.alloc(32, 4).toString('base64')]]);
  const backend = {
    get: async (id) => map.get(id),
    put: async (id, value) => map.set(id, structuredClone(value)),
    close() {},
  };
  const open = () => openEncryptedHistory({ identity, passphrase: 'test-only passphrase', backend });
  const first = await open();
  let original;
  try {
    state.failPrepare = devices[1].deviceId;
    await assert.rejects(send(make(first)), /prepare failure/);
    original = (await first.read(conversation.id))[0];
    assert.equal(original.targets.length, 1);
    assert.equal(JSON.stringify([...map]).includes(text), false);
  } finally {
    first.close();
  }
  const reopened = await open();
  try {
    state.failPrepare = null;
    const rows = await retry(make(reopened));
    assert.equal(rows[0].status, 'sent');
    assert.equal(rows[0].messageId, original.messageId);
    assert.deepEqual(state.sent[0].targets[0], original.targets[0]);
    assert.equal(state.encrypted.length, 2);
  } finally {
    reopened.close();
  }
});
