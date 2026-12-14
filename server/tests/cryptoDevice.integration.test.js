import test from 'node:test';

import assert from 'node:assert/strict';

import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';

import { once } from 'node:events';

import mongoose from 'mongoose';

import { createApp } from '../src/app.js';

import { getUserModel } from '../src/models/User.js';

import { getSessionModel } from '../src/models/Session.js';

import { getCryptoDeviceModel } from '../src/models/CryptoDevice.js';

import { canonicalJson } from '../src/security/matrixKeyValidation.js';

import { hashPassword } from '../src/security/passwordService.js';

import { SESSION_COOKIE_NAME } from '../src/security/sessionToken.js';

import { issueSession, findActiveSession } from '../src/services/sessionService.js';

import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';

/* ========================================
   REAL SIGNED KEY FIXTURES
   ======================================== */

function unpaddedBase64(buffer) {
  return buffer.toString('base64').replace(/=+$/, '');
}

function rawPublicKey(publicKey) {
  return unpaddedBase64(
    publicKey
      .export({
        format: 'der',
        type: 'spki',
      })
      .subarray(-32),
  );
}

function createAgreementKey() {
  const { publicKey } = generateKeyPairSync('x25519');

  return rawPublicKey(publicKey);
}

function createBundle(
  accountId,

  deviceId = randomUUID().replaceAll('-', '').toUpperCase(),

  identityKeys = null,
) {
  const matrixUserId = `@${accountId}:parallax.invalid`;

  const signingIdentity = identityKeys?.signingIdentity ?? generateKeyPairSync('ed25519');

  const agreementKey = identityKeys?.agreementKey ?? createAgreementKey();

  const signingKey = rawPublicKey(signingIdentity.publicKey);

  function signed(object) {
    const signature = sign(
      null,

      Buffer.from(canonicalJson(object), 'utf8'),

      signingIdentity.privateKey,
    );

    return {
      ...object,

      signatures: {
        [matrixUserId]: {
          [`ed25519:${deviceId}`]: unpaddedBase64(signature),
        },
      },
    };
  }

  const keyUpload = {
    device_keys: signed({
      user_id: matrixUserId,

      device_id: deviceId,

      algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],

      keys: {
        [`ed25519:${deviceId}`]: signingKey,

        [`curve25519:${deviceId}`]: agreementKey,
      },
    }),

    one_time_keys: {
      'signed_curve25519:one': signed({
        key: createAgreementKey(),
      }),

      'signed_curve25519:two': signed({
        key: createAgreementKey(),
      }),
    },

    fallback_keys: {
      'signed_curve25519:fallback': signed({
        key: createAgreementKey(),

        fallback: true,
      }),
    },
  };

  return {
    deviceId,

    keyUpload,

    identityKeys: {
      signingIdentity,

      agreementKey,
    },
  };
}

/* ========================================
   DEVICE REGISTRY INTEGRATION
   ======================================== */

test(
  'cryptographic device registry enforces ownership, signatures, immutability and capacity',

  { timeout: 120000 },

  async (t) => {
    assert.ok(process.env.MONGODB_URI);

    assert.equal(
      process.env.NODE_ENV,

      'development',
    );

    const databaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    let server;

    let connected = false;

    let databaseAvailable = true;

    /* ====================================
       SAFE TEST CLEANUP
       ==================================== */

    t.after(async () => {
      try {
        if (server?.listening) {
          await new Promise((resolve, reject) => {
            server.close((error) => {
              if (error) {
                reject(error);
                return;
              }

              resolve();
            });
          });
        }
      } finally {
        try {
          if (connected) {
            assert.equal(connection.name, databaseName);

            assert.match(databaseName, /^parallax_test_[a-f0-9]{24}$/);

            for (const name of ['users', 'sessions', 'cryptoDevices', 'authThrottle']) {
              try {
                await connection.db.collection(name).drop();
              } catch (error) {
                if (error.code !== 26) {
                  throw error;
                }
              }
            }
          }
        } finally {
          await connection.close();
        }
      }
    });

    /* ====================================
       ISOLATED DATABASE
       ==================================== */

    await connection.openUri(
      process.env.MONGODB_URI,

      {
        dbName: databaseName,

        maxPoolSize: 4,

        minPoolSize: 0,

        serverSelectionTimeoutMS: 10000,

        autoCreate: false,

        autoIndex: false,
      },
    );

    connected = true;

    const User = getUserModel(connection);

    const Session = getSessionModel(connection);

    const CryptoDevice = getCryptoDeviceModel(connection);

    await User.createIndexes();

    await Session.createIndexes();

    await CryptoDevice.createIndexes();

    /* ====================================
       INDEPENDENT ACCOUNTS
       ==================================== */

    const passwordHash = await hashPassword('parallax-crypto-integration-password');

    const alice = await User.create({
      username: '_cryptoalice',

      passwordHash,
    });

    const bob = await User.create({
      username: '_cryptobob',

      passwordHash,
    });

    const aliceId = String(alice._id);

    const bobId = String(bob._id);

    const aliceToken = await issueSession(alice._id, null, Session);

    const bobToken = await issueSession(bob._id, null, Session);

    const aliceSession = await findActiveSession(aliceToken, Session);

    const bobSession = await findActiveSession(bobToken, Session);

    assert.ok(aliceSession);

    assert.ok(bobSession);

    /* ====================================
       HTTP SERVER
       ==================================== */

    const app = createApp({
      userModel: User,

      databaseConnected: () => databaseAvailable && connection.readyState === 1,
    });

    server = app.listen(0, '127.0.0.1');

    await once(server, 'listening');

    const baseUrl = `http://127.0.0.1:${server.address().port}/api/crypto`;

    async function request(
      path,

      { method = 'GET', token = null, origin = DEVELOPMENT_ORIGIN, payload } = {},
    ) {
      const headers = {};

      if (origin !== null) {
        headers.Origin = origin;
      }

      if (token) {
        headers.Cookie = `${SESSION_COOKIE_NAME}=${token}`;
      }

      if (payload !== undefined) {
        headers['Content-Type'] = 'application/json';
      }

      const response = await fetch(
        `${baseUrl}${path}`,

        {
          method,

          headers,

          body: payload === undefined ? undefined : JSON.stringify(payload),
        },
      );

      return {
        status: response.status,

        headers: response.headers,

        data: await response.json(),
      };
    }

    function register(
      fixture,

      token = aliceToken,

      sessionId = aliceSession.sessionId,
    ) {
      return request(
        `/devices/${fixture.deviceId}`,

        {
          method: 'PUT',

          token,

          payload: {
            sessionId,

            keyUpload: fixture.keyUpload,
          },
        },
      );
    }

    /* ====================================
       CANONICAL JSON FIXTURE
       ==================================== */

    assert.equal(
      canonicalJson({
        z: true,
        a: {
          d: 'text',
          b: 'value',
        },
      }),

      '{"a":{"b":"value","d":"text"},"z":true}',
    );

    /* ====================================
       ANONYMOUS AND FOREIGN ORIGINS
       ==================================== */

    const anonymous = await request('/devices');

    assert.equal(anonymous.status, 401);

    const foreignOrigin = await request('/devices', {
      token: aliceToken,

      origin: 'https://foreign.example',
    });

    assert.equal(foreignOrigin.status, 403);

    const initial = createBundle(aliceId);

    const anonymousWrite = await register(initial, null);

    assert.equal(anonymousWrite.status, 401);

    const foreignWrite = await request(
      `/devices/${initial.deviceId}`,

      {
        method: 'PUT',

        token: aliceToken,

        origin: 'https://foreign.example',

        payload: {
          sessionId: aliceSession.sessionId,

          keyUpload: initial.keyUpload,
        },
      },
    );

    assert.equal(foreignWrite.status, 403);

    /* ====================================
       STALE SESSION AND FOREIGN IDENTITY
       ==================================== */

    const stale = await register(initial, aliceToken, randomUUID());

    assert.equal(stale.status, 409);

    assert.equal(stale.data.error.code, 'SESSION_CHANGED');

    const foreign = await register(
      initial,

      bobToken,

      bobSession.sessionId,
    );

    assert.equal(foreign.status, 400);

    /* ====================================
       SIGNATURE TAMPERING
       ==================================== */

    const altered = structuredClone({
      deviceId: initial.deviceId,

      keyUpload: initial.keyUpload,
    });

    altered.keyUpload.one_time_keys['signed_curve25519:one'].key = createAgreementKey();

    const rejected = await register(altered);

    assert.equal(rejected.status, 400);

    assert.equal(rejected.data.error.code, 'INVALID_CRYPTO_SIGNATURE');

    const alteredDevice = structuredClone({
      deviceId: initial.deviceId,

      keyUpload: initial.keyUpload,
    });

    alteredDevice.keyUpload.device_keys.keys[`curve25519:${initial.deviceId}`] =
      createAgreementKey();

    const rejectedDevice = await register(alteredDevice);

    assert.equal(rejectedDevice.status, 400);

    assert.equal(rejectedDevice.data.error.code, 'INVALID_CRYPTO_SIGNATURE');

    const unexpectedFields = structuredClone({
      deviceId: initial.deviceId,

      keyUpload: initial.keyUpload,
    });

    unexpectedFields.keyUpload.privateKey = 'forbidden-fixture-field';

    const rejectedFields = await register(unexpectedFields);

    assert.equal(rejectedFields.status, 400);

    assert.equal(
      await CryptoDevice.countDocuments({
        userId: aliceId,
      }),

      0,
    );

    /* ====================================
       SUCCESSFUL INITIAL REGISTRATION
       ==================================== */

    const created = await register(initial);

    assert.equal(created.status, 201);

    assert.equal(
      created.data.device.deviceId,

      initial.deviceId,
    );

    assert.equal(
      created.data.device.status,

      'pending',
    );

    assert.equal(
      created.data.one_time_key_counts.signed_curve25519,

      2,
    );

    assert.equal(
      created.headers.get('cache-control'),

      'no-store',
    );

    /* ====================================
       IDEMPOTENT RETRIES
       ==================================== */

    const retried = await register(initial);

    assert.equal(retried.status, 200);

    assert.deepEqual(retried.data, created.data);

    const conflicting = createBundle(aliceId, initial.deviceId);

    const conflict = await register(conflicting);

    assert.equal(conflict.status, 409);

    assert.equal(conflict.data.error.code, 'CRYPTO_DEVICE_CONFLICT');

    /* ====================================
       REUSED IDENTITY KEYS
       ==================================== */

    const duplicate = createBundle(
      aliceId,

      undefined,

      initial.identityKeys,
    );

    const duplicateResult = await register(duplicate);

    assert.equal(duplicateResult.status, 409);

    assert.equal(
      duplicateResult.data.error.code,

      'CRYPTO_KEYS_ALREADY_REGISTERED',
    );

    /* ====================================
       CONCURRENT DEVICE CAPACITY
       ==================================== */

    const candidates = Array.from(
      { length: 6 },

      () => createBundle(aliceId),
    );

    const results = await Promise.all(candidates.map((fixture) => register(fixture)));

    assert.equal(
      results.filter((result) => result.status === 201).length,

      4,
    );

    const denied = results.filter((result) => result.status === 409);

    assert.equal(denied.length, 2);

    for (const result of denied) {
      assert.equal(
        result.data.error.code,

        'CRYPTO_DEVICE_LIMIT_REACHED',
      );
    }

    const persisted = await CryptoDevice.find({
      userId: aliceId,
    });

    assert.equal(persisted.length, 5);

    assert.equal(
      new Set(persisted.map((device) => device.slot)).size,

      5,
    );

    /* ====================================
       ACCOUNT-ISOLATED DEVICE LIST
       ==================================== */

    const aliceDevices = await request('/devices', {
      token: aliceToken,
    });

    assert.equal(aliceDevices.status, 200);

    assert.equal(aliceDevices.data.devices.length, 5);

    for (const device of aliceDevices.data.devices) {
      assert.deepEqual(
        Object.keys(device).sort(),

        ['createdAt', 'deviceId', 'keys', 'matrixUserId', 'oneTimeKeyCount', 'status'].sort(),
      );

      assert.equal(device.status, 'pending');
    }

    const bobDevices = await request('/devices', {
      token: bobToken,
    });

    assert.deepEqual(
      bobDevices.data.devices,

      [],
    );

    const bobRegistration = await register(
      createBundle(bobId),

      bobToken,

      bobSession.sessionId,
    );

    assert.equal(bobRegistration.status, 201);

    /* ====================================
       DATABASE UNAVAILABILITY
       ==================================== */

    databaseAvailable = false;

    const unavailable = await request('/devices', {
      token: aliceToken,
    });

    assert.equal(unavailable.status, 503);

    databaseAvailable = true;
  },
);
