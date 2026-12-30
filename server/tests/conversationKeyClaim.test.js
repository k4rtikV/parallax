import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import express from 'express';
import { createConversationRouter } from '../src/routes/conversationRoutes.js';
import {
  envelopeSignatureMessage,
  inboxSignatureMessage,
  inboxEventsSignatureMessage,
} from '@parallax/shared';
import { buildClaimMessage } from '../src/services/conversationKeyClaim.js';
import { canonicalJson, signedKeyDigest } from '../src/security/matrixKeyValidation.js';
import { apiErrorHandler } from '../src/errors/ApiError.js';
import {
  createSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../src/security/sessionToken.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';

const accountId = '0123456789abcdef01234567';
const peerId = '0123456789abcdef01234568';
const outsiderId = '0123456789abcdef01234569';
const conversationId = '1123456789abcdef01234567';
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const base64 = (value) => value.toString('base64').replace(/=+$/, '');

function makeRecord(userId, deviceId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const signingKey = base64(publicKey.export({ format: 'der', type: 'spki' }).subarray(-32));
  const agreementKey = base64(randomBytes(32));
  const matrixUserId = '@' + userId + ':parallax.invalid';
  function signObject(value) {
    return {
      ...value,
      signatures: {
        [matrixUserId]: {
          ['ed25519:' + deviceId]: base64(
            sign(null, Buffer.from(canonicalJson(value)), privateKey),
          ),
        },
      },
    };
  }
  const deviceKeys = signObject({
    user_id: matrixUserId,
    device_id: deviceId,
    algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],
    keys: { ['ed25519:' + deviceId]: signingKey, ['curve25519:' + deviceId]: agreementKey },
  });
  const entries = [0, 1].map((i) => {
    const signed = signObject({ key: base64(randomBytes(32)) });
    return {
      id: 'signed_curve25519:' + i,
      kind: 'one-time',
      state: 'available',
      key: signed.key,
      digest: signedKeyDigest(signed),
      signedJson: canonicalJson(signed),
    };
  });
  return {
    privateKey,
    record: {
      _id: deviceId,
      userId,
      deviceId,
      matrixUserId,
      signingKey,
      agreementKey,
      status: 'pending',
      deviceKeys: canonicalJson(deviceKeys),
      inventoryRevision: 0,
      keyInventory: { entries },
    },
  };
}
function query(value) {
  return Object.assign(Promise.resolve(value), {
    select() {
      return this;
    },
    sort() {
      return this;
    },
    limit() {
      return this;
    },
    lean: async () => structuredClone(value),
  });
}

for (const enforcement of [false, true])
  test(
    'key claim route enforces membership, possession and atomic consumption (authorization ' +
      enforcement +
      ')',
    async (t) => {
      const source = makeRecord(accountId, 'A'.repeat(32));
      const target = makeRecord(peerId, 'B'.repeat(32));
      const other = makeRecord(peerId, 'C'.repeat(32));
      const records = [source.record, target.record, other.record];
      const users = [accountId, peerId, outsiderId].map((_id, i) => ({
        _id,
        username: '_user' + i,
        status: 'active',
        createdAt: new Date(),
      }));
      const tokens = users.map(() => createSessionToken());
      const sessions = users.map((user, i) => ({
        userId: user._id,
        tokenHash: hashSessionToken(tokens[i]),
        sessionId,
        expiresAt: new Date(Date.now() + 60000),
        absoluteExpiresAt: new Date(Date.now() + 60000),
      }));
      const saved = {
        _id: conversationId,
        participantA: accountId,
        participantB: peerId,
        createdAt: new Date(),
      };
      const match = (record, filter) =>
        Object.entries(filter).every(([k, v]) =>
          v && typeof v === 'object' && '$in' in v ? v.$in.includes(record[k]) : record[k] === v,
        );
      let stored = null;
      let acknowledgments = 0;
      let stream = null;
      const initialized = (id, extra = []) => ({
        version: 1,
        revision: 1,
        rootDeviceId: id,
        authorized: [id, ...extra],
        requested: [],
      });
      const models = {
        userModel: {
          findOne(filter) {
            return query(users.find((x) => match(x, filter)));
          },
        },
        conversationModel: {
          findOne(filter) {
            return query(
              filter._id === saved._id && filter.$or.some((f) => match(saved, f)) ? saved : null,
            );
          },
        },
        sessionModel: {
          async findOne(filter) {
            return sessions.find((s) => s.tokenHash === filter.tokenHash);
          },
        },
        deviceModel: {
          findOne(filter) {
            return query(records.find((x) => match(x, filter)));
          },
          find(filter) {
            return query(records.filter((x) => match(x, filter)));
          },
          async updateOne(filter, update) {
            const record = records.find((x) => match(x, filter));
            if (!record) return { acknowledged: true, matchedCount: 0 };
            Object.assign(record, structuredClone(update.$set));
            return { acknowledged: true, matchedCount: 1 };
          },
        },
        databaseConnected: () => true,
        enforcement,
        messageModel: {
          findOne(filter) {
            return query(stored && match(stored, filter) ? stored : null);
          },
          async create(record) {
            stored = { ...record, _id: 'd'.repeat(24), createdAt: new Date() };
            return stored;
          },
          find(filter) {
            return query(
              stored && filter.senderDeviceId.$in.includes(stored.senderDeviceId) ? [stored] : [],
            );
          },
          async updateMany() {
            acknowledgments++;
          },
        },
        realtime: {
          publish() {},
          subscribe(args) {
            stream = args;
            args.res.status(200).end();
            return true;
          },
        },
      };
      const app = express();
      app.use('/api/conversations', createConversationRouter(models));
      app.use(apiErrorHandler);
      const server = app.listen(0, '127.0.0.1');
      t.after(() => new Promise((resolve) => server.close(resolve)));
      await once(server, 'listening');

      const fields = {
        sessionId,
        sourceDeviceId: source.record.deviceId,
        targetDeviceId: target.record.deviceId,
        signingKey: target.record.signingKey,
        agreementKey: target.record.agreementKey,
      };
      async function request(path, body, actor = 0) {
        const res = await fetch(
          'http://127.0.0.1:' +
            server.address().port +
            '/api/conversations/' +
            conversationId +
            '/key-claim' +
            path,
          {
            method: 'POST',
            headers: {
              Origin: DEVELOPMENT_ORIGIN,
              'Content-Type': 'application/json',
              ...(actor === -1 ? {} : { Cookie: SESSION_COOKIE_NAME + '=' + tokens[actor] }),
            },
            body: JSON.stringify(body),
          },
        );
        return { status: res.status, data: await res.json() };
      }
      function proof(nonce, f = fields, privateKey = source.privateKey) {
        const fallbackId = JSON.stringify([
          conversationId,
          peerId,
          f.targetDeviceId,
          f.signingKey,
          f.agreementKey,
        ]);
        return base64(
          sign(
            null,
            Buffer.from(
              buildClaimMessage({
                accountId,
                deviceId: f.sourceDeviceId,
                sessionId,
                nonce,
                fallbackId,
              }),
            ),
            privateKey,
          ),
        );
      }
      if (enforcement) {
        const base = 'http://127.0.0.1:' + server.address().port + '/api/conversations/';
        async function post(path, body, actor = 0) {
          const res = await fetch(base + conversationId + path, {
            method: 'POST',
            headers: {
              Origin: DEVELOPMENT_ORIGIN,
              'Content-Type': 'application/json',
              Cookie: SESSION_COOKIE_NAME + '=' + tokens[actor],
            },
            body: JSON.stringify(body),
          });
          return { status: res.status, data: await res.json() };
        }
        const messageId = crypto.randomUUID();
        const envelope = {
          deviceId: target.record.deviceId,
          signingKey: target.record.signingKey,
          agreementKey: target.record.agreementKey,
          ciphertext: JSON.stringify({
            algorithm: 'm.olm.v1.curve25519-aes-sha2',
            sender_key: source.record.agreementKey,
            ciphertext: { [target.record.agreementKey]: { body: 'A'.repeat(64), type: 0 } },
          }),
        };
        envelope.signature = base64(
          sign(
            null,
            Buffer.from(
              envelopeSignatureMessage({
                conversationId,
                senderAccountId: accountId,
                senderDeviceId: source.record.deviceId,
                recipientAccountId: peerId,
                messageId,
                target: envelope,
              }),
            ),
            source.privateKey,
          ),
        );
        const send = {
          sessionId,
          deviceId: source.record.deviceId,
          messageId,
          targets: [envelope],
        };
        const streamURL = (device, actorId, privateKey, conversation = null) => {
          const issuedAt = Date.now();
          const signature = base64(
            sign(
              null,
              Buffer.from(
                inboxEventsSignatureMessage({
                  accountId: actorId,
                  deviceId: device,
                  sessionId,
                  conversationId: conversation,
                  issuedAt,
                }),
              ),
              privateKey,
            ),
          );
          return new URLSearchParams({
            sessionId,
            deviceId: device,
            issuedAt: String(issuedAt),
            signature,
          });
        };
        const getEvents = async (params, actor = 0) =>
          fetch(base + 'events?' + params, {
            headers: {
              Origin: DEVELOPMENT_ORIGIN,
              Cookie: SESSION_COOKIE_NAME + '=' + tokens[actor],
            },
          });
        users[1].deviceTrust = initialized(target.record.deviceId, [other.record.deviceId]);
        assert.equal((await request('/challenge', fields)).status, 403);
        assert.equal((await post('/messages/send', send)).status, 403);
        assert.equal(stored, null);
        assert.equal(
          (await getEvents(streamURL(source.record.deviceId, accountId, source.privateKey))).status,
          403,
        );
        users[0].deviceTrust = initialized(source.record.deviceId);
        assert.equal((await getEvents(new URLSearchParams({ sessionId }))).status, 403);
        assert.equal(
          (
            await getEvents(
              streamURL(source.record.deviceId, accountId, source.privateKey, conversationId),
            )
          ).status,
          403,
        );
        assert.equal(
          (await getEvents(streamURL(source.record.deviceId, accountId, source.privateKey))).status,
          200,
        );
        assert.equal(await stream.authorize(), true);
        delete users[0].deviceTrust;
        await assert.rejects(stream.authorize(), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
        users[0].deviceTrust = initialized(source.record.deviceId);
        users[1].deviceTrust = initialized(other.record.deviceId);
        assert.equal((await post('/messages/send', send)).status, 409);
        assert.equal(stored, null);
        assert.equal((await request('/challenge', fields)).status, 409);
        users[1].deviceTrust = initialized(target.record.deviceId, [other.record.deviceId]);
        assert.equal((await post('/messages/send', send)).status, 200);
        function inboxBody(action, values) {
          const issuedAt = Date.now();
          const deviceId = target.record.deviceId;
          const signature = base64(
            sign(
              null,
              Buffer.from(
                inboxSignatureMessage({
                  action,
                  accountId: peerId,
                  deviceId,
                  sessionId,
                  conversationId,
                  issuedAt,
                  values,
                }),
              ),
              target.privateKey,
            ),
          );
          return {
            sessionId,
            deviceId,
            issuedAt,
            signature,
            [action === 'read' ? 'senderDeviceIds' : 'ids']: values,
          };
        }
        const read = () => post('/messages/inbox', inboxBody('read', [source.record.deviceId]), 1);
        assert.equal((await read()).data.messages.length, 1);
        delete users[0].deviceTrust;
        assert.deepEqual((await read()).data.messages, []);
        users[0].deviceTrust = initialized(source.record.deviceId);
        users[1].deviceTrust = initialized(other.record.deviceId);
        assert.equal((await read()).status, 403);
        assert.equal((await post('/messages/ack', inboxBody('ack', [stored._id]), 1)).status, 403);
        assert.equal(acknowledgments, 0);
        assert.equal((await post('/messages/send', send)).status, 200);
        users[1].deviceTrust = initialized(target.record.deviceId, [other.record.deviceId]);
        assert.equal((await post('/messages/ack', inboxBody('ack', [stored._id]), 1)).status, 200);
        assert.equal(acknowledgments, 1);
      }
      assert.equal((await request('/challenge', fields, -1)).status, 401);
      assert.equal((await request('/challenge', fields, 2)).status, 404);
      assert.equal((await request('/challenge', { ...fields, sessionId: 'stale' })).status, 409);
      assert.equal(
        (await request('/challenge', { ...fields, signingKey: other.record.signingKey })).status,
        409,
      );
      assert.equal(
        (await request('/challenge', { ...fields, sourceDeviceId: other.record.deviceId })).status,
        404,
      );
      const challenge = await request('/challenge', fields);
      assert.equal(challenge.status, 200);
      const nonce = challenge.data.nonce;
      assert.equal(
        (await request('', { ...fields, nonce, signature: proof(nonce, fields, other.privateKey) }))
          .status,
        403,
      );
      const otherFields = {
        ...fields,
        targetDeviceId: other.record.deviceId,
        signingKey: other.record.signingKey,
        agreementKey: other.record.agreementKey,
      };
      assert.notEqual(
        (await request('', { ...otherFields, nonce, signature: proof(nonce, otherFields) })).status,
        200,
      );
      assert.equal(target.record.inventoryRevision, 0);
      assert.equal(other.record.inventoryRevision, 0);
      const valid = { ...fields, nonce, signature: proof(nonce) };
      const replies = await Promise.all([request('', valid), request('', valid)]);
      assert.deepEqual(replies.map((x) => x.status).sort(), [200, 409]);
      const claimed = replies.find((x) => x.status === 200).data;
      assert.equal(claimed.peerId, peerId);
      assert.equal(claimed.targetDeviceId, target.record.deviceId);
      assert.equal(claimed.keyId, 'signed_curve25519:0');
      assert.equal(target.record.keyInventory.entries[0].state, 'consumed');
      assert.equal(Object.hasOwn(target.record.keyInventory.entries[0], 'signedJson'), false);
      assert.equal(other.record.inventoryRevision, 0);
      const next = (await request('/challenge', fields)).data.nonce;
      const second = await request('', { ...fields, nonce: next, signature: proof(next) });
      assert.equal(second.data.keyId, 'signed_curve25519:1');
      const exhausted = (await request('/challenge', fields)).data.nonce;
      assert.equal(
        (await request('', { ...fields, nonce: exhausted, signature: proof(exhausted) })).status,
        409,
      );
      assert.equal(target.record.inventoryRevision, 2);
      const retired = (await request('/challenge', fields)).data.nonce;
      target.record.status = 'retired';
      assert.equal(
        (await request('', { ...fields, nonce: retired, signature: proof(retired) })).status,
        409,
      );
      target.record.status = 'pending';
      source.record.status = 'retired';
      assert.equal((await request('/challenge', fields)).status, 404);
    },
  );
