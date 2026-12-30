import test from 'node:test';
import assert from 'node:assert/strict';
import { createEncryptedMessaging } from '../src/crypto/encryptedMessaging.js';
import { openEncryptedHistory } from '../src/crypto/encryptedHistory.js';
import { envelopeSignatureMessage, MESSAGE_TYPE } from '@parallax/shared';

const key = (byte) => Buffer.alloc(32, byte).toString('base64').replace(/=+$/, '');
const base64 = (bytes) => Buffer.from(bytes).toString('base64').replace(/=+$/, '');
const identity = {
  accountId: 'a'.repeat(24),
  deviceId: 'A'.repeat(32),
  keys: { ed25519: key(1), curve25519: key(2) },
};
const conversation = {
  id: 'c'.repeat(24),
  peer: { id: 'b'.repeat(24), username: '_peer' },
};
const text = 'Authenticated inbound plaintext';
const userId = '@' + conversation.peer.id + ':parallax.invalid';
const createdAt = '2026-12-18T08:36:00.000Z';

async function fixture() {
  const signing = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const device = {
    deviceId: 'B'.repeat(32),
    agreementKey: key(3),
    signingKey: base64(await crypto.subtle.exportKey('raw', signing.publicKey)),
  };
  const message = {
    id: 'd'.repeat(24),
    messageId: crypto.randomUUID(),
    conversationId: conversation.id,
    senderAccountId: conversation.peer.id,
    senderDeviceId: device.deviceId,
    recipientAccountId: identity.accountId,
    createdAt,
    target: {
      deviceId: identity.deviceId,
      signingKey: identity.keys.ed25519,
      agreementKey: identity.keys.curve25519,
      ciphertext: JSON.stringify({
        algorithm: 'm.olm.v1.curve25519-aes-sha2',
        sender_key: device.agreementKey,
        ciphertext: {
          [identity.keys.curve25519]: { body: Buffer.alloc(64, 5).toString('base64'), type: 0 },
        },
      }),
    },
  };
  async function signEnvelope(value) {
    value.target.signature = base64(
      await crypto.subtle.sign(
        'Ed25519',
        signing.privateKey,
        new TextEncoder().encode(envelopeSignatureMessage(value)),
      ),
    );
  }
  await signEnvelope(message);
  const state = { rows: [], inbox: [message], acks: [], decrypts: 0, reads: 0 };
  const history = {
    async read() {
      return structuredClone(state.rows);
    },
    async write(_id, rows) {
      if (state.failWrite?.(rows)) throw new Error('simulated history write failure');
      state.rows = structuredClone(rows);
    },
  };
  class DecryptedToDeviceEvent {
    get encryptionInfo() {
      return {
        isSenderVerified: () => !state.untrustedEvent,
        senderCurve25519Key: device.agreementKey,
        senderDevice: device.deviceId,
        sender: userId,
        free() {},
      };
    }
    get rawEvent() {
      return JSON.stringify({
        sender: userId,
        type: MESSAGE_TYPE,
        content: {
          conversationId: conversation.id,
          messageId: message.messageId,
          senderAccountId: conversation.peer.id,
          senderDeviceId: device.deviceId,
          recipientAccountId: identity.accountId,
          recipientDeviceId: identity.deviceId,
          text,
          ...state.overrideContent,
        },
      });
    }
    free() {}
  }
  function make(store = history) {
    return createEncryptedMessaging({
      identity,
      sessionId: crypto.randomUUID(),
      history: store,
      run: (operation, signal = new AbortController().signal) => operation(signal),
      busy: () => false,
      checkIdentity: async () => {},
      verifiedDirectory: async () => [device],
      sign: async () => 'A'.repeat(86),
      sdk: {
        UserId: class {},
        DeviceId: class {},
        DeviceLists: class {},
        DecryptedToDeviceEvent,
      },
      machine: {
        async getDevice() {
          return {
            isDeleted: () => false,
            isBlacklisted: () => false,
            isLocallyTrusted: () => !state.untrusted,
            ed25519Key: { toBase64: () => device.signingKey },
            curve25519Key: { toBase64: () => device.agreementKey },
            free() {},
          };
        },
        async receiveSyncChangesMsc4186() {
          const [row] = await store.read(conversation.id);
          assert.equal(row.status, 'receiving');
          assert.equal(row.signature, message.target.signature);
          assert.ok(row.receiveAttempts >= 1);
          state.decrypts++;
          state.onDecrypt?.();
          if (state.failDecrypt) return [];
          return [new DecryptedToDeviceEvent()];
        },
      },
      transport: {
        async inbox() {
          state.reads++;
          return structuredClone(state.inbox);
        },
        async ack({ fields }) {
          const [row] = await store.read(conversation.id);
          assert.equal(row.status, 'received');
          assert.equal(row.text, text);
          state.acks.push(fields.ids);
          if (state.failAck) throw new Error('simulated lost ack');
          state.inbox = [];
        },
      },
    });
  }
  return { state, make, message, signEnvelope };
}

const sync = (messaging, signal) => messaging.sync({ conversation, signal });

test('receive journals before SDK decryption and acknowledges only durable plaintext', async () => {
  const { state, make, message } = await fixture();
  const result = await sync(make());
  assert.equal(result.rows[0].text, text);
  assert.equal(result.rows[0].status, 'received');
  assert.deepEqual(state.acks, [[message.id]]);
  assert.equal(state.decrypts, 1);
  assert.equal(Object.hasOwn(state.rows[0], 'receiveAttempts'), false);
});

test('initial journal write failure performs neither SDK decrypt nor ack', async () => {
  const { state, make } = await fixture();
  state.failWrite = () => true;
  await assert.rejects(sync(make()), /history write failure/);
  assert.equal(state.decrypts, 0);
  assert.deepEqual(state.acks, []);
  assert.deepEqual(state.rows, []);
});

test('transient SDK failure stays receiving and recovers on a later sync', async () => {
  const { state, make } = await fixture();
  const messaging = make();
  state.failDecrypt = true;
  const first = await sync(messaging);
  assert.equal(first.rows[0].status, 'receiving');
  assert.match(first.warning, /awaiting recovery/);
  assert.equal(state.rows[0].receiveAttempts, 1);
  assert.deepEqual(state.acks, []);
  state.failDecrypt = false;
  const second = await sync(messaging);
  assert.equal(second.rows[0].status, 'received');
  assert.equal(state.decrypts, 2);
  assert.equal(state.acks.length, 1);
});

test('SDK failures have a durable retry limit across reopened messaging leases', async () => {
  const { state, make } = await fixture();
  state.failDecrypt = true;
  for (let i = 0; i < 3; i++) await sync(make());
  const exhausted = await sync(make());
  assert.equal(exhausted.rows[0].status, 'failed');
  assert.equal(state.rows[0].receiveAttempts, 3);
  assert.equal(state.decrypts, 3);
  assert.deepEqual(state.acks, []);
});

test('scope validation failure is permanent and is never acknowledged', async () => {
  const { state, make } = await fixture();
  state.overrideContent = { recipientAccountId: 'f'.repeat(24) };
  const messaging = make();
  const result = await sync(messaging);
  assert.equal(result.rows[0].status, 'failed');
  await sync(messaging);
  assert.equal(state.decrypts, 1);
  assert.deepEqual(state.acks, []);
  assert.equal(state.rows[0].text, '');
});

test('unverified SDK sender event is permanently blocked', async () => {
  const { state, make } = await fixture();
  state.untrustedEvent = true;
  const result = await sync(make());
  assert.equal(result.rows[0].status, 'failed');
  assert.deepEqual(state.acks, []);
});

test('post-decrypt write failure resumes from unlocked checkpoint without SDK replay', async () => {
  const { state, make } = await fixture();
  const messaging = make();
  state.failWrite = (rows) => rows[0].status === 'received';
  await assert.rejects(sync(messaging), /history write failure/);
  assert.equal(state.rows[0].status, 'receiving');
  assert.equal(state.decrypts, 1);
  assert.deepEqual(state.acks, []);
  await assert.rejects(sync(messaging), /history write failure/);
  assert.equal(state.reads, 1);
  state.failWrite = null;
  const result = await sync(messaging);
  assert.equal(result.rows[0].status, 'received');
  assert.equal(state.decrypts, 1);
  assert.equal(state.acks.length, 1);
});

test('lock flushes an outstanding checkpoint without acknowledging the server', async () => {
  const { state, make } = await fixture();
  const messaging = make();
  state.failWrite = (rows) => rows[0].status === 'received';
  await assert.rejects(sync(messaging), /history write failure/);
  state.failWrite = null;
  await messaging.close();
  assert.equal(state.rows[0].status, 'received');
  assert.deepEqual(state.acks, []);
  await sync(make());
  assert.equal(state.decrypts, 1);
  assert.equal(state.acks.length, 1);
});

test('cancellation during SDK operation commits plaintext but defers acknowledgement', async () => {
  const { state, make } = await fixture();
  const controller = new AbortController();
  state.onDecrypt = () => controller.abort();
  const messaging = make();
  await assert.rejects(sync(messaging, controller.signal), { name: 'AbortError' });
  assert.equal(state.rows[0].status, 'received');
  assert.deepEqual(state.acks, []);
  await sync(messaging);
  assert.equal(state.decrypts, 1);
  assert.equal(state.acks.length, 1);
});

test('lost ack retries without duplicate messages or SDK replay', async () => {
  const { state, make, message } = await fixture();
  state.failAck = true;
  await assert.rejects(sync(make()), /lost ack/);
  state.failAck = false;
  state.inbox = [message, message];
  const result = await sync(make());
  assert.equal(result.rows.length, 1);
  assert.equal(state.decrypts, 1);
  assert.deepEqual(state.acks, [[message.id], [message.id]]);
});

test('redelivery is reauthenticated before acknowledgment despite saved plaintext', async () => {
  const { state, make, message } = await fixture();
  state.failAck = true;
  await assert.rejects(sync(make()), /lost ack/);
  state.failAck = false;
  message.target.ciphertext += ' ';
  await assert.rejects(sync(make()), /signature verification failed/);
  assert.equal(state.acks.length, 1);
  assert.equal(state.decrypts, 1);
});

test('changed signed envelope with same message ID is rejected', async () => {
  const { state, make, message, signEnvelope } = await fixture();
  state.failAck = true;
  await assert.rejects(sync(make()), /lost ack/);
  state.failAck = false;
  message.target.ciphertext += ' ';
  await signEnvelope(message);
  await assert.rejects(sync(make()), /Conflicting message identifier/);
  assert.equal(state.acks.length, 1);
  assert.equal(state.decrypts, 1);
});

test('legacy receiving rows can recover, while legacy failed rows remain blocked', async () => {
  const { state, make } = await fixture();
  state.failDecrypt = true;
  await sync(make());
  delete state.rows[0].receiveAttempts;
  state.failDecrypt = false;
  state.rows[0].status = 'failed';
  await sync(make());
  assert.equal(state.decrypts, 1);
  assert.deepEqual(state.acks, []);
  state.rows[0].status = 'receiving';
  await sync(make());
  assert.equal(state.rows[0].status, 'received');
  assert.equal(state.decrypts, 2);
});

test('durable received history survives reopening after failed acknowledgement', async () => {
  const { state, make } = await fixture();
  const map = new Map([['salt', Buffer.alloc(32, 4).toString('base64')]]);
  const backend = {
    get: async (id) => map.get(id),
    put: async (id, value) => map.set(id, structuredClone(value)),
    close() {},
  };
  const open = () =>
    openEncryptedHistory({ identity, passphrase: 'test-only passphrase', backend });
  const first = await open();
  try {
    state.failAck = true;
    await assert.rejects(sync(make(first)), /lost ack/);
    assert.equal((await first.read(conversation.id))[0].status, 'received');
    assert.equal(await make(first).unreadCount(conversation), 1);
    assert.equal(JSON.stringify([...map]).includes(text), false);
    assert.equal(JSON.stringify([...map]).includes('unread'), false);
  } finally {
    first.close();
  }
  const reopened = await open();
  try {
    state.failAck = false;
    const messaging = make(reopened);
    await sync(messaging);
    assert.equal(state.decrypts, 1);
    assert.equal(state.acks.length, 2);
    assert.equal(await messaging.unreadCount(conversation), 1);
    const [row] = await messaging.cached(conversation);
    await messaging.markRead({ conversation, displayedIds: [row.id] });
    assert.equal(await messaging.unreadCount(conversation), 0);
  } finally {
    reopened.close();
  }
});

test('a durable unread receipt survives reload and lost ACK, and redelivery cannot re-mark it unread', async () => {
  const { state, make } = await fixture();
  state.failAck = true;
  await assert.rejects(sync(make()), /lost ack/);
  const reopened = make();
  assert.equal(await reopened.unreadCount(conversation), 1);
  const [row] = await reopened.cached(conversation);
  await reopened.markRead({ conversation, displayedIds: [row.id] });
  assert.equal(await reopened.unreadCount(conversation), 0);
  state.failAck = false;
  await sync(reopened);
  assert.equal(await make().unreadCount(conversation), 0);
  assert.equal(state.decrypts, 1);
});

test('only displayed received rows can be marked read; failed persistence preserves unread', async () => {
  const { state, make } = await fixture();
  const messaging = make();
  await sync(messaging);
  const [row] = await messaging.cached(conversation);
  await messaging.markRead({ conversation, displayedIds: ['unrelated'] });
  assert.equal(await messaging.unreadCount(conversation), 1);
  state.failWrite = () => true;
  await assert.rejects(
    messaging.markRead({ conversation, displayedIds: [row.id] }),
    /history write failure/,
  );
  assert.equal(await messaging.unreadCount(conversation), 1);
  state.failWrite = null;
  await messaging.markRead({ conversation, displayedIds: [row.id] });
  assert.equal(await messaging.unreadCount(conversation), 0);
});
