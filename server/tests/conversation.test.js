import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import express from 'express';
import Conversation from '../src/models/Conversation.js';
import { createConversationRouter } from '../src/routes/conversationRoutes.js';
import { apiErrorHandler } from '../src/errors/ApiError.js';
import { canonicalJson } from '../src/security/matrixKeyValidation.js';
import {
  createSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../src/security/sessionToken.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';

const ids = ['0123456789abcdef01234567', '0123456789abcdef01234568', '0123456789abcdef01234569'];
const conversationId = '1123456789abcdef01234567';
const deviceId = 'A'.repeat(32);

test('conversation schema enforces ordered distinct members and unique pair index', async () => {
  await new Conversation({ participantA: ids[0], participantB: ids[1] }).validate();
  await assert.rejects(() =>
    new Conversation({ participantA: ids[1], participantB: ids[0] }).validate(),
  );
  await assert.rejects(() =>
    new Conversation({ participantA: ids[0], participantB: ids[0] }).validate(),
  );
  assert.ok(
    Conversation.schema
      .indexes()
      .some(
        ([keys, options]) => keys.participantA === 1 && keys.participantB === 1 && options.unique,
      ),
  );
});

function signedDevice(userId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const signingKey = publicKey
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('base64')
    .replace(/=+$/, '');
  const agreementKey = randomBytes(32).toString('base64').replace(/=+$/, '');
  const matrixUserId = '@' + userId + ':parallax.invalid';
  const keys = {
    user_id: matrixUserId,
    device_id: deviceId,
    algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],
    keys: { ['ed25519:' + deviceId]: signingKey, ['curve25519:' + deviceId]: agreementKey },
  };
  keys.signatures = {
    [matrixUserId]: {
      ['ed25519:' + deviceId]: sign(null, Buffer.from(canonicalJson(keys)), privateKey)
        .toString('base64')
        .replace(/=+$/, ''),
    },
  };
  return {
    userId,
    deviceId,
    matrixUserId,
    signingKey,
    agreementKey,
    deviceKeys: canonicalJson(keys),
    status: 'pending',
    oneTimeKeys: 'do not return',
  };
}

test('authenticated conversation route persists one pair, isolates outsiders and validates public device signatures', async (t) => {
  const users = ids.map((id, i) => ({
    _id: id,
    username: '_user' + i,
    status: 'active',
    createdAt: new Date(),
  }));
  const tokens = ids.map(() => createSessionToken());
  const sessions = ids.map((id, i) => ({
    userId: id,
    tokenHash: hashSessionToken(tokens[i]),
    sessionId: '01234567-1234-4123-8123-0123456789a' + i,
    expiresAt: new Date(Date.now() + 60000),
    absoluteExpiresAt: new Date(Date.now() + 60000),
  }));
  let saved = null;
  let creates = 0;
  let peerDevice = signedDevice(ids[1]);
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
      lean: async () => value,
    });
  }
  const userModel = {
    findOne(filter) {
      return query(users.find((user) => user._id === filter._id && user.status === filter.status));
    },
    find(filter) {
      return query(
        users.filter((user) => filter._id.$in.includes(user._id) && user.status === filter.status),
      );
    },
  };
  function matches(filter) {
    if (!saved) return false;
    if (
      filter.$or &&
      !filter.$or.some((entry) =>
        Object.entries(entry).every(([key, value]) => saved[key] === value),
      )
    )
      return false;
    if (typeof filter._id === 'string' && filter._id !== saved._id) return false;
    if (filter._id?.$gt && saved._id <= filter._id.$gt) return false;
    if (filter.participantA && saved.participantA !== filter.participantA) return false;
    return !filter.participantB || saved.participantB === filter.participantB;
  }
  const conversationModel = {
    findOne(filter) {
      return query(matches(filter) ? saved : null);
    },
    find(filter) {
      return query(matches(filter) ? [saved] : []);
    },
    async create(pair) {
      creates++;
      if (saved) throw Object.assign(new Error('duplicate'), { code: 11000 });
      saved = { ...pair, _id: conversationId, createdAt: new Date() };
      return saved;
    },
  };
  const sessionModel = {
    async findOne(filter) {
      return sessions.find((session) => session.tokenHash === filter.tokenHash);
    },
  };
  const deviceModel = {
    find(filter) {
      return query(
        peerDevice.userId === filter.userId && peerDevice.status === filter.status
          ? [peerDevice]
          : [],
      );
    },
  };
  const app = express();
  app.use(
    '/api/conversations',
    createConversationRouter({
      userModel,
      conversationModel,
      sessionModel,
      deviceModel,
      databaseConnected: () => true,
    }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');

  async function request(actor, path, payload, options = {}) {
    const res = await fetch(
      'http://127.0.0.1:' + server.address().port + '/api/conversations' + path,
      {
        method: 'POST',
        headers: {
          Origin: options.origin ?? DEVELOPMENT_ORIGIN,
          'Content-Type': 'application/json',
          ...(options.anonymous ? {} : { Cookie: SESSION_COOKIE_NAME + '=' + tokens[actor] }),
        },
        body: JSON.stringify({ sessionId: sessions[actor].sessionId, ...payload }),
      },
    );
    return { status: res.status, data: await res.json() };
  }
  assert.equal((await request(0, '/open', { peerId: ids[0] })).status, 400);
  assert.equal((await request(0, '/open', { peerId: ids[1] }, { anonymous: true })).status, 401);
  assert.equal(
    (await request(0, '/open', { peerId: ids[1] }, { origin: 'https://foreign.invalid' })).status,
    403,
  );
  assert.equal(
    (await request(0, '/open', { peerId: ids[1], sessionId: sessions[1].sessionId })).status,
    409,
  );
  const opened = await request(0, '/open', { peerId: ids[1] });
  assert.equal(opened.status, 200);
  assert.equal(opened.data.conversation.id, conversationId);
  assert.deepEqual(opened.data.conversation.peer, { id: ids[1], username: '_user1' });
  const reverse = await request(1, '/open', { peerId: ids[0] });
  assert.equal(reverse.data.conversation.id, conversationId);
  assert.deepEqual(reverse.data.conversation.peer, { id: ids[0], username: '_user0' });
  assert.equal(creates, 1);
  const page = await request(1, '/list', { after: null });
  assert.equal(page.data.conversations[0].id, conversationId);
  assert.equal((await request(2, '/list', { after: null })).data.conversations.length, 0);
  assert.equal((await request(2, '/' + conversationId + '/devices', {})).status, 404);
  const keys = await request(0, '/' + conversationId + '/devices', {});
  assert.equal(keys.status, 200);
  assert.deepEqual(keys.data.devices, [JSON.parse(peerDevice.deviceKeys)]);
  assert.equal(JSON.stringify(keys.data).includes('do not return'), false);
  assert.deepEqual((await request(1, '/' + conversationId + '/devices', {})).data.devices, []);
  peerDevice.status = 'retired';
  assert.deepEqual((await request(0, '/' + conversationId + '/devices', {})).data.devices, []);
  peerDevice.status = 'pending';
  const corrupt = JSON.parse(peerDevice.deviceKeys);
  corrupt.keys['curve25519:' + deviceId] = randomBytes(32).toString('base64').replace(/=+$/, '');
  peerDevice = { ...peerDevice, deviceKeys: JSON.stringify(corrupt) };
  assert.equal((await request(0, '/' + conversationId + '/devices', {})).status, 500);
  users[1].status = 'disabled';
  assert.equal((await request(0, '/' + conversationId + '/devices', {})).status, 404);
  assert.equal((await request(0, '/open', { peerId: ids[1] })).status, 404);
  assert.equal(
    (await request(0, '/list', { after: null })).data.conversations[0].peer.username,
    null,
  );
});
