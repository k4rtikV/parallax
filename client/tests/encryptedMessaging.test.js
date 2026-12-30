import test from 'node:test';
import assert from 'node:assert/strict';
import * as sdk from '@matrix-org/matrix-sdk-crypto-wasm';
import { createPeerVerification, deviceFingerprint } from '../src/crypto/peerVerification.js';
import { openEncryptedHistory } from '../src/crypto/encryptedHistory.js';
import express from 'express';
import { once } from 'node:events';
import { createConversationRouter } from '../../server/src/routes/conversationRoutes.js';
import { apiErrorHandler } from '../../server/src/errors/ApiError.js';
import {
  createSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../../server/src/security/sessionToken.js';
import { DEVELOPMENT_ORIGIN } from '../../server/src/middleware/authSecurity.js';
import EncryptedMessage from '../../server/src/models/EncryptedMessage.js';
import { pendingInboxSignatureMessage } from '@parallax/shared';

const aId = '0123456789abcdef01234567',
  bId = '0123456789abcdef01234568',
  cId = '0123456789abcdef01234569';
const conversationId = '1123456789abcdef01234567',
  sessionId = '01234567-1234-4123-8123-0123456789ab';
const conversation = (peer) => ({
  id: conversationId,
  peer: { id: peer, username: peer === aId ? '_actvt' : '_karticc' },
});
function store() {
  const map = new Map();
  return {
    map,
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key),
  };
}
function historyBackend() {
  const map = new Map([
    ['salt', btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))],
  ]);
  return {
    map,
    get: async (key) => map.get(key),
    put: async (key, value) => map.set(key, structuredClone(value)),
    close() {},
  };
}
async function makeDevice(accountId, deviceId) {
  const userId = '@' + accountId + ':parallax.invalid';
  const machine = await sdk.OlmMachine.initialize(
    new sdk.UserId(userId),
    new sdk.DeviceId(deviceId),
  );
  const requests = await machine.outgoingRequests(),
    uploadRequest = requests.find((x) => x.type === sdk.RequestType.KeysUpload);
  const upload = JSON.parse(uploadRequest.body);
  await machine.markRequestAsSent(
    uploadRequest.id,
    uploadRequest.type,
    JSON.stringify({ one_time_key_counts: { signed_curve25519: 50 } }),
  );
  requests.forEach((x) => x.free?.());
  const device = {
    deviceId,
    signingKey: upload.device_keys.keys['ed25519:' + deviceId],
    agreementKey: upload.device_keys.keys['curve25519:' + deviceId],
    deviceKeys: upload.device_keys,
  };
  const identity = {
    accountId,
    userId,
    deviceId,
    keys: { ed25519: device.signingKey, curve25519: device.agreementKey },
  };
  return {
    machine,
    device,
    identity,
    keys: Object.entries(upload.one_time_keys),
    status: 'pending',
  };
}
function query(value) {
  return Object.assign(Promise.resolve(value), {
    select() {
      return this;
    },
    lean: async () => structuredClone(value),
    sort() {
      return this;
    },
    limit() {
      return this;
    },
  });
}
function mockModels(devices) {
  const records = [];
  const saved = {
    _id: conversationId,
    participantA: aId,
    participantB: bId,
    createdAt: new Date(),
  };
  const status = devices.map((x) => ({
    userId: x.identity.accountId,
    deviceId: x.device.deviceId,
    signingKey: x.device.signingKey,
    agreementKey: x.device.agreementKey,
    status: 'pending',
    matrixUserId: x.identity.userId,
    deviceKeys: JSON.stringify(x.device.deviceKeys),
  }));
  const match = (x, filter) => Object.entries(filter).every(([key, value]) => x[key] === value);
  const models = {
    userModel: {
      find(filter) {
        return query(
          [aId, bId, cId]
            .filter((id) => filter._id.$in.includes(id))
            .map((id) => ({ _id: id, username: '_user', status: 'active' })),
        );
      },
      findOne(filter) {
        return query(
          [aId, bId, cId].includes(filter._id)
            ? { _id: filter._id, username: '_user', status: 'active' }
            : null,
        );
      },
    },
    conversationModel: {
      find(filter) {
        return query(
          filter._id.$in.includes(conversationId) && filter.$or.some((f) => match(saved, f))
            ? [saved]
            : [],
        );
      },
      findOne(filter) {
        return query(
          filter._id === conversationId && filter.$or.some((f) => match(saved, f)) ? saved : null,
        );
      },
    },
    deviceModel: {
      findOne(filter) {
        return query(status.find((x) => match(x, filter)));
      },
      find(filter) {
        return query(status.filter((x) => match(x, filter)));
      },
    },
    messageModel: {
      findOne(filter) {
        return query(records.find((x) => match(x, filter)) ?? null);
      },
      async create(value) {
        const record = {
          ...structuredClone(value),
          _id: (records.length + 1).toString(16).padStart(24, '0'),
          createdAt: new Date(),
        };
        record.targets.forEach((x) => (x.receivedAt = null));
        records.push(record);
        return record;
      },
      find(filter) {
        if (!filter.senderDeviceId) {
          return query(
            records
              .filter(
                (x) =>
                  x.recipientAccountId === filter.recipientAccountId &&
                  (!filter.conversationId || x.conversationId > filter.conversationId.$gt) &&
                  x.targets.some((target) => match(target, filter.targets.$elemMatch)),
              )
              .map((x) => ({ conversationId: x.conversationId })),
          );
        }
        return query(
          records
            .filter(
              (x) =>
                x.conversationId === filter.conversationId &&
                x.recipientAccountId === filter.recipientAccountId &&
                x.senderAccountId === filter.senderAccountId &&
                filter.senderDeviceId.$in.includes(x.senderDeviceId) &&
                x.targets.some((t) => match(t, filter.targets.$elemMatch)),
            )
            .slice(0, 20),
        );
      },
      async updateMany(filter, update, options) {
        for (const record of records)
          if (
            filter._id.$in.includes(record._id) &&
            record.conversationId === filter.conversationId &&
            record.recipientAccountId === filter.recipientAccountId &&
            record.senderAccountId === filter.senderAccountId
          ) {
            for (const target of record.targets)
              if (
                Object.entries(options.arrayFilters[0]).every(([k, v]) => target[k.slice(7)] === v)
              )
                target.receivedAt = update.$set['targets.$[target].receivedAt'];
          }
        return { acknowledged: true };
      },
    },
  };
  return { models, records, status };
}

test('real Olm messages pass through authenticated HTTP delivery, retry without duplicates, exclude unverified devices and retain encrypted history', async (t) => {
  await sdk.initAsync();
  const a = await makeDevice(aId, 'A'.repeat(32)),
    b = await makeDevice(bId, 'B'.repeat(32)),
    extra = await makeDevice(bId, 'C'.repeat(32));
  const all = [a, b, extra];
  const { models, records, status } = mockModels(all);
  const tokens = new Map([aId, bId, cId].map((id) => [id, createSessionToken()]));
  const sessions = Array.from(tokens, ([userId, token]) => ({
    userId,
    tokenHash: hashSessionToken(token),
    sessionId,
    expiresAt: new Date(Date.now() + 60000),
    absoluteExpiresAt: new Date(Date.now() + 60000),
  }));
  const app = express();
  app.use(
    '/api/conversations',
    createConversationRouter({
      ...models,
      sessionModel: {
        async findOne(query) {
          return sessions.find((x) => x.tokenHash === query.tokenHash);
        },
      },
      databaseConnected: () => true,
    }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  async function events(accountId, expectedSession = sessionId, headers = {}, accountWide = false) {
    return fetch(
      'http://127.0.0.1:' +
        server.address().port +
        '/api/conversations/' +
        (accountWide ? '' : conversationId + '/') +
        'events?sessionId=' +
        encodeURIComponent(expectedSession),
      {
        signal: AbortSignal.timeout(5000),
        headers: {
          Accept: 'text/event-stream',
          ...(accountId ? { Cookie: SESSION_COOKIE_NAME + '=' + tokens.get(accountId) } : {}),
          ...headers,
        },
      },
    );
  }
  async function pendingHttp(device, override = {}) {
    const accountId = device.identity.accountId;
    const deviceId = device.identity.deviceId;
    const issuedAt = Date.now();
    const after = null;
    const signatures = await device.machine.sign(
      pendingInboxSignatureMessage({
        accountId,
        deviceId,
        sessionId,
        issuedAt,
        after,
      }),
    );
    let signature;
    try {
      signature = JSON.parse(signatures.asJSON())[device.identity.userId]['ed25519:' + deviceId];
    } finally {
      signatures.free?.();
    }
    const response = await fetch(
      'http://127.0.0.1:' + server.address().port + '/api/conversations/pending-inbox',
      {
        method: 'POST',
        headers: {
          Origin: DEVELOPMENT_ORIGIN,
          'Content-Type': 'application/json',
          Cookie: SESSION_COOKIE_NAME + '=' + tokens.get(accountId),
        },
        body: JSON.stringify({ sessionId, deviceId, issuedAt, after, signature, ...override }),
      },
    );
    return { status: response.status, data: await response.json() };
  }
  async function http(action, accountId, body) {
    const res = await fetch(
      'http://127.0.0.1:' +
        server.address().port +
        '/api/conversations/' +
        conversationId +
        '/messages/' +
        action,
      {
        method: 'POST',
        headers: {
          Origin: DEVELOPMENT_ORIGIN,
          'Content-Type': 'application/json',
          ...(accountId ? { Cookie: SESSION_COOKIE_NAME + '=' + tokens.get(accountId) } : {}),
        },
        body: JSON.stringify({ sessionId, ...body }),
      },
    );
    const data = await res.json();
    return { status: res.status, data };
  }
  async function call(action, accountId, body) {
    const result = await http(action, accountId, body);
    if (result.status !== 200)
      throw new Error(result.data.error?.message || 'HTTP delivery rejected');
    assert.equal(result.data.sessionId, sessionId);
    return result.data;
  }
  const backA = historyBackend(),
    backB = historyBackend();
  const passphrase = 'testing-a-long-local-encryption-passphrase';
  const hA = await openEncryptedHistory({ identity: a.identity, passphrase, backend: backA });
  const hB = await openEncryptedHistory({ identity: b.identity, passphrase, backend: backB });
  let failSend = true,
    failAck = true,
    failReceiveWrite = true,
    claimed = [];
  let sentBody, inboxBody;
  const transport = (device) => ({
    async send(args) {
      sentBody = {
        deviceId: args.deviceId,
        messageId: args.messageId,
        targets: structuredClone(args.targets),
      };
      const result = await call('send', device.identity.accountId, sentBody);
      if (failSend) {
        failSend = false;
        throw new Error('simulated lost send response');
      }
      return result.createdAt;
    },
    async inbox(args) {
      inboxBody = structuredClone(args.fields);
      return (await call('inbox', device.identity.accountId, args.fields)).messages;
    },
    async ack(args) {
      if (failAck) {
        failAck = false;
        throw new Error('simulated lost ack');
      }
      return call('ack', device.identity.accountId, args.fields);
    },
  });
  const makePeers = (device, history) =>
    createPeerVerification({
      machine: device.machine,
      sdk,
      identity: device.identity,
      sessionId,
      storage: store(),
      history,
      directory: async ({ peerId }) =>
        all
          .filter(
            (x) =>
              x.identity.accountId === peerId &&
              status.find((y) => y.deviceId === x.device.deviceId).status === 'pending',
          )
          .map((x) => x.device),
      challenge: async () => 'N'.repeat(43),
      claimKey: async ({ fields }) => {
        claimed.push(fields.targetDeviceId);
        const found = all.find((x) => x.device.deviceId === fields.targetDeviceId);
        const [keyId, signedKey] = found.keys.shift();
        return { keyId, signedKey };
      },
      checkIdentity: async () => {},
      messageTransport: transport(device),
    });
  const pa = makePeers(a, hA),
    pb = makePeers(b, {
      ...hB,
      async write(id, rows) {
        if (failReceiveWrite && rows.some((row) => row.status === 'received')) {
          failReceiveWrite = false;
          throw new Error('simulated post-decrypt history write failure');
        }
        await hB.write(id, rows);
      },
    });
  const ca = conversation(bId),
    cb = conversation(aId);
  const first = 'hello from _actvt 👋';
  const second = 'response from _karticc';
  let reader;
  try {
    for (const [response, status] of [
      [await events(null), 401],
      [await events(null, sessionId, {}, true), 401],
      [await events(bId, 'wrong', {}, true), 409],
      [await events(cId), 404],
      [await events(bId, 'wrong'), 409],
      [await events(bId, sessionId, { Origin: 'https://untrusted.example' }), 403],
      [await events(bId, sessionId, { 'Sec-Fetch-Site': 'cross-site' }), 403],
    ]) {
      assert.equal(response.status, status);
      await response.body.cancel();
    }
    const live = await events(bId, sessionId, {}, true);
    assert.equal(live.status, 200);
    assert.match(live.headers.get('Content-Type'), /^text\/event-stream/);
    reader = live.body.getReader();
    let buffered = '';
    async function frame() {
      while (!buffered.includes('\n\n')) {
        const chunk = await reader.read();
        assert.equal(chunk.done, false);
        buffered += new TextDecoder().decode(chunk.value);
      }
      const end = buffered.indexOf('\n\n');
      const value = buffered.slice(0, end);
      buffered = buffered.slice(end + 2);
      return value;
    }
    assert.equal(await frame(), 'event: ready\ndata: {}');
    await assert.rejects(pa.messages.send({ conversation: ca, text: first }), /Verify at least/);
    await pa.verify({
      conversation: ca,
      device: b.device,
      fingerprint: await deviceFingerprint({ accountId: bId, ...b.device }),
    });
    await pb.verify({
      conversation: cb,
      device: a.device,
      fingerprint: await deviceFingerprint({ accountId: aId, ...a.device }),
    });
    await assert.rejects(
      pa.messages.send({ conversation: ca, text: first }),
      /simulated lost send/,
    );
    assert.equal(records.length, 1);
    assert.equal(await frame(), 'event: inbox\ndata: {}');
    await reader.cancel();
    reader = undefined;
    const pending = await pendingHttp(b);
    assert.equal(pending.status, 200);
    assert.deepEqual(
      pending.data.conversations.map((item) => item.id),
      [conversationId],
    );
    assert.equal(pending.data.nextCursor, null);
    assert.deepEqual((await pendingHttp(extra)).data.conversations, []);
    assert.deepEqual((await pendingHttp(a)).data.conversations, []);
    assert.equal((await pendingHttp(b, { signature: 'A'.repeat(86) })).status, 403);
    assert.equal(records[0].targets.length, 1);
    assert.equal(records[0].targets[0].deviceId, b.device.deviceId);
    assert.deepEqual(claimed, [b.device.deviceId]);
    assert.equal(JSON.stringify(records).includes(first), false);
    assert.equal(JSON.stringify([...backA.map]).includes(first), false);
    assert.equal((await pa.messages.cached(ca))[0].status, 'pending');
    const original = records[0].targets[0].ciphertext;
    const retry = await pa.messages.retry({ conversation: ca });
    assert.equal(records.length, 1);
    assert.equal(retry[0].status, 'sent');
    assert.equal(records[0].targets[0].ciphertext, original);
    assert.equal((await http('send', null, sentBody)).status, 401);
    assert.equal((await http('send', cId, sentBody)).status, 404);
    assert.equal((await http('send', aId, { ...sentBody, sessionId: 'wrong' })).status, 409);
    assert.equal((await http('send', aId, { ...sentBody, text: first })).status, 400);
    const forged = structuredClone(sentBody);
    forged.targets[0].signature = 'A'.repeat(86);
    assert.equal((await http('send', aId, forged)).status, 403);
    assert.equal(records.length, 1);
    await new EncryptedMessage({ ...records[0], _id: undefined }).validate();
    const savedCiphertext = records[0].targets[0].ciphertext;
    const tampered = JSON.parse(savedCiphertext);
    const body = tampered.ciphertext[b.device.agreementKey];
    body.body = (body.body[0] === 'A' ? 'B' : 'A') + body.body.slice(1);
    records[0].targets[0].ciphertext = JSON.stringify(tampered);
    await assert.rejects(pb.messages.sync({ conversation: cb }), /signature verification failed/);
    assert.deepEqual(await pb.messages.cached(cb), []);
    assert.equal(records[0].targets[0].receivedAt, null);
    records[0].targets[0].ciphertext = savedCiphertext;
    await assert.rejects(
      pb.messages.sync({ conversation: cb }),
      /simulated post-decrypt history write failure/,
    );
    assert.equal((await pb.messages.cached(cb))[0].status, 'receiving');
    assert.equal(records[0].targets[0].receivedAt, null);
    await assert.rejects(pb.messages.sync({ conversation: cb }), /simulated lost ack/);
    assert.equal((await pb.messages.cached(cb))[0].text, first);
    assert.equal(records[0].targets[0].receivedAt, null);
    assert.equal(
      (await http('inbox', bId, { ...inboxBody, deviceId: extra.device.deviceId })).status,
      403,
    );
    assert.equal((await http('inbox', cId, inboxBody)).status, 404);
    assert.equal(
      (
        await http('ack', bId, {
          deviceId: b.device.deviceId,
          issuedAt: Date.now(),
          ids: [records[0]._id],
          signature: 'A'.repeat(86),
        })
      ).status,
      403,
    );
    assert.equal(records[0].targets[0].receivedAt, null);
    const synced = await pb.messages.sync({ conversation: cb });
    assert.equal(synced.rows.length, 1);
    assert.equal(synced.rows[0].text, first);
    assert.ok(records[0].targets[0].receivedAt instanceof Date);
    assert.deepEqual((await pendingHttp(b)).data.conversations, []);
    assert.equal(await pb.messages.unreadCount(cb), 1);
    await pb.messages.markRead({ conversation: cb, displayedIds: [synced.rows[0].id] });
    assert.equal(await pb.messages.unreadCount(cb), 0);
    const sent = await pb.messages.send({ conversation: cb, text: second });
    assert.equal(sent.at(-1).status, 'sent');
    assert.equal(records.length, 2);
    const received = await pa.messages.sync({ conversation: ca });
    assert.equal(received.rows.at(-1).text, second);
    assert.equal(JSON.stringify(records).includes(second), false);
    assert.equal(JSON.stringify([...backB.map]).includes(second), false);
    // Wrong passphrase or copying an encrypted conversation blob to another conversation cannot decrypt it.
    const reopened = await openEncryptedHistory({
      identity: a.identity,
      passphrase,
      backend: backA,
    });
    assert.equal((await reopened.read(conversationId)).length, 2);
    const wrong = await openEncryptedHistory({
      identity: a.identity,
      passphrase: 'wrong-but-long-passphrase',
      backend: backA,
    });
    await assert.rejects(wrong.read(conversationId), /Unable to decrypt/);
    wrong.close();
    reopened.close();
    await pa.forget({ conversation: ca, device: b.device });
    await assert.rejects(
      pa.messages.send({ conversation: ca, text: 'blocked' }),
      /Verify at least/,
    );
    assert.equal(records.length, 2);
  } finally {
    await reader?.cancel().catch(() => {});
    await pa.close();
    await pb.close();
    hA.close();
    hB.close();
    all.forEach((x) => x.machine.close());
  }
});
