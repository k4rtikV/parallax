import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { once } from 'node:events';

import { createAuthRouter } from '../src/routes/authRoutes.js';
import { apiErrorHandler } from '../src/errors/ApiError.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';
import { createSessionToken, SESSION_COOKIE_NAME } from '../src/security/sessionToken.js';
import { DISCOVERY_LIMITS } from '../src/services/throttleService.js';

const OWNER = { _id: '0123456789abcdef01234567', username: '_owner', createdAt: new Date() };
const PEER = { _id: '0123456789abcdef01234568', username: '_peer', passwordHash: 'private' };
const SESSION = '01234567-1234-4123-8123-0123456789ab';

test('authenticated discovery route enforces exact matching, session binding and quotas', async (t) => {
  const token = createSessionToken();
  const counters = new Map();
  let lookups = 0;
  const app = express();
  const userModel = {
    findOne(filter) {
      if (filter._id) return Promise.resolve(OWNER);
      lookups++;
      assert.equal(filter.status, 'active');
      assert.equal(typeof filter.username, 'string');
      return {
        select(fields) {
          assert.equal(fields, '_id username');
          return { lean: async () => (filter.username === PEER.username ? PEER : null) };
        },
      };
    },
  };
  const sessionModel = {
    async findOne() {
      return {
        userId: OWNER._id,
        sessionId: SESSION,
        expiresAt: new Date(Date.now() + 60000),
        absoluteExpiresAt: new Date(Date.now() + 60000),
      };
    },
  };
  const throttleModel = {
    async updateOne(filter, _update, options) {
      const count = counters.get(filter._id);
      if (count === undefined && options.upsert) {
        counters.set(filter._id, 1);
        return { acknowledged: true, matchedCount: 0, upsertedCount: 1 };
      }
      if (count < filter.count.$lt) {
        counters.set(filter._id, count + 1);
        return { acknowledged: true, matchedCount: 1, upsertedCount: 0 };
      }
      return { acknowledged: true, matchedCount: 0, upsertedCount: 0 };
    },
  };
  app.use(
    '/api/auth',
    createAuthRouter({ userModel, sessionModel, throttleModel, databaseConnected: () => true }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  async function lookup(username, options = {}) {
    const response = await fetch(
      'http://127.0.0.1:' + server.address().port + '/api/auth/discover',
      {
        method: 'POST',
        headers: {
          Origin: options.origin ?? DEVELOPMENT_ORIGIN,
          'Content-Type': 'application/json',
          ...(options.signedOut ? {} : { Cookie: SESSION_COOKIE_NAME + '=' + token }),
        },
        body: JSON.stringify(options.body ?? { username, sessionId: options.sessionId ?? SESSION }),
      },
    );
    return {
      status: response.status,
      data: await response.json(),
      retryAfter: response.headers.get('retry-after'),
    };
  }

  assert.equal((await lookup('_peer', { signedOut: true })).status, 401);
  assert.equal((await lookup('_peer', { origin: 'https://foreign.invalid' })).status, 403);
  assert.equal(lookups, 0);
  assert.deepEqual((await lookup('_PEER')).data, {
    user: { id: PEER._id, username: PEER.username },
    sessionId: SESSION,
  });
  assert.deepEqual((await lookup('_missing')).data, { user: null, sessionId: SESSION });
  assert.deepEqual((await lookup('_owner')).data, { user: null, sessionId: SESSION });
  assert.deepEqual((await lookup('_pee')).data, { user: null, sessionId: SESSION });
  assert.equal((await lookup({ $ne: null })).status, 400);
  assert.equal(
    (await lookup('_peer', { body: { username: '_peer', sessionId: SESSION, extra: true } }))
      .status,
    400,
  );
  assert.equal(
    (await lookup('_peer', { sessionId: '11234567-1234-4123-8123-0123456789ab' })).status,
    409,
  );
  assert.equal(lookups, 3);
  for (let index = 7; index < DISCOVERY_LIMITS.accountAttempts; index++) {
    assert.equal((await lookup('_missing')).status, 200);
  }
  const blocked = await lookup('_peer');
  assert.equal(blocked.status, 429);
  assert.equal(blocked.data.error.code, 'DISCOVERY_RATE_LIMITED');
  assert.ok(Number(blocked.retryAfter) > 0);
});
