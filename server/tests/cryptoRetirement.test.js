import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';

import { createCryptoRouter } from '../src/routes/cryptoRoutes.js';
import { apiErrorHandler } from '../src/errors/ApiError.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';
import {
  createSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../src/security/sessionToken.js';
import { hashPassword } from '../src/security/passwordService.js';
import { getCryptoKeyInventory } from '../src/services/cryptoKeyInventory.js';

const accountId = '0123456789abcdef01234567';
const otherId = '0123456789abcdef01234568';
const deviceId = 'A'.repeat(32);
const otherDeviceId = 'B'.repeat(32);
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const password = 'synthetic-retirement-password';

test('retirement requires the authenticated owner, fresh password and session; it is permanently idempotent', async (t) => {
  const passwordHash = await hashPassword(password);
  const token = createSessionToken();
  const owner = {
    _id: accountId,
    username: '_owner',
    status: 'active',
    passwordHash,
    createdAt: new Date(),
  };
  const session = {
    userId: accountId,
    sessionId,
    lastActivityAt: new Date(),
    expiresAt: new Date(Date.now() + 60000),
    absoluteExpiresAt: new Date(Date.now() + 60000),
    tokenHash: hashSessionToken(token),
  };
  const owned = { userId: accountId, deviceId, status: 'pending' };
  const other = { userId: otherId, deviceId: otherDeviceId, status: 'pending' };
  const devices = [owned, other];
  let writes = 0;
  function query(value) {
    return Object.assign(Promise.resolve(value), {
      select() {
        return this;
      },
      lean: async () => value,
    });
  }
  const userModel = {
    findOne(filter) {
      return query(filter._id === owner._id || filter.username === owner.username ? owner : null);
    },
  };
  const sessionModel = {
    async findOne(filter) {
      return filter.tokenHash === session.tokenHash ? session : null;
    },
  };
  const throttleModel = {
    async updateOne() {
      return { acknowledged: true, matchedCount: 1, upsertedCount: 0 };
    },
  };
  const deviceModel = {
    findOne(filter) {
      return query(
        devices.find((device) => Object.entries(filter).every(([k, v]) => device[k] === v)),
      );
    },
    async findOneAndUpdate(filter, update) {
      const device = devices.find((entry) =>
        Object.entries(filter).every(([k, v]) => entry[k] === v),
      );
      if (!device) return null;
      Object.assign(device, update.$set);
      writes++;
      return device;
    },
  };
  const app = express();
  app.use(
    '/api/crypto',
    createCryptoRouter({
      userModel,
      sessionModel,
      throttleModel,
      deviceModel,
      databaseConnected: () => true,
    }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');

  async function request(id, body, anonymous = false) {
    const res = await fetch(
      'http://127.0.0.1:' + server.address().port + '/api/crypto/devices/' + id + '/retire',
      {
        method: 'POST',
        headers: {
          Origin: DEVELOPMENT_ORIGIN,
          'Content-Type': 'application/json',
          ...(anonymous ? {} : { Cookie: SESSION_COOKIE_NAME + '=' + token }),
        },
        body: JSON.stringify({ sessionId, password, confirm: 'RETIRE', ...body }),
      },
    );
    return { status: res.status, result: await res.json() };
  }
  assert.equal((await request(deviceId, {}, true)).status, 401);
  assert.equal((await request(deviceId, { sessionId: 'stale' })).status, 409);
  assert.equal((await request(deviceId, { confirm: 'wrong' })).status, 400);
  assert.equal((await request(deviceId, { password: 'wrong-test-password' })).status, 401);
  assert.equal((await request(otherDeviceId, {})).status, 404);
  assert.equal(writes, 0);
  assert.equal(other.status, 'pending');

  const first = await request(deviceId, {});
  assert.equal(first.status, 200);
  assert.deepEqual(first.result, { sessionId, deviceId, retired: true });
  assert.equal(owned.status, 'retired');
  assert.ok(owned.retiredAt instanceof Date);
  assert.equal((await request(deviceId, {})).status, 200);
  assert.equal(writes, 1);
  assert.equal(other.status, 'pending');
  await assert.rejects(
    () => getCryptoKeyInventory({ userId: accountId, deviceId, model: deviceModel }),
    { code: 'CRYPTO_DEVICE_NOT_FOUND' },
  );
});
