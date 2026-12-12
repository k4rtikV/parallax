import test from 'node:test';

import assert from 'node:assert/strict';

import { randomUUID } from 'node:crypto';

import { once } from 'node:events';

import mongoose from 'mongoose';

import { createApp } from '../src/app.js';

import { getUserModel } from '../src/models/User.js';

import { verifyPassword } from '../src/security/passwordService.js';

import { DEVELOPMENT_ORIGIN, REGISTRATION_LIMIT } from '../src/middleware/authSecurity.js';

const TEST_PASSWORD = 'parallax-integration-test-password';

/* ========================================
   REGISTRATION INTEGRATION
   ======================================== */

test(
  'registration API enforces security and persists real password hashes',

  { timeout: 60000 },

  async (t) => {
    const uri = process.env.MONGODB_URI;

    assert.ok(
      uri,

      'MONGODB_URI is required.',
    );

    assert.equal(
      process.env.NODE_ENV,

      'development',
    );

    /*
     * Atlas-compatible database name:
     * 14-character prefix + 24 random characters.
     */

    const databaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    let server;

    let collectionCreated = false;

    /* ====================================
       ISOLATED TEST CLEANUP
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
          if (collectionCreated) {
            assert.equal(
              connection.readyState,

              1,

              'Temporary test collection requires cleanup.',
            );

            assert.equal(
              connection.name,

              databaseName,
            );

            assert.ok(databaseName.startsWith('parallax_test_'));

            await connection.db.collection('users').drop();
          }
        } finally {
          await connection.close();
        }
      }
    });

    /* ====================================
       CREATE ISOLATED DATABASE CONNECTION
       ==================================== */

    await connection.openUri(uri, {
      dbName: databaseName,

      maxPoolSize: 2,

      minPoolSize: 0,

      serverSelectionTimeoutMS: 10000,

      autoCreate: false,

      autoIndex: false,
    });

    assert.equal(
      connection.name,

      databaseName,
    );

    const User = getUserModel(connection);

    await User.createIndexes();

    collectionCreated = true;

    /* ====================================
       CREATE ISOLATED HTTP SERVER
       ==================================== */

    const app = createApp({
      userModel: User,

      databaseConnected: () => connection.readyState === 1,
    });

    server = app.listen(
      0,

      '127.0.0.1',
    );

    await once(server, 'listening');

    const { port } = server.address();

    const url = `http://127.0.0.1:${port}/api/auth/register`;

    async function request(
      payload,

      options = {},
    ) {
      const response = await fetch(url, {
        method: 'POST',

        headers: {
          Origin: DEVELOPMENT_ORIGIN,

          'Content-Type': 'application/json',

          ...options.headers,
        },

        body: options.rawBody ?? JSON.stringify(payload),
      });

      return {
        status: response.status,

        headers: response.headers,

        data: await response.json(),
      };
    }

    const validPayload = {
      username: '_ACTVT',

      password: TEST_PASSWORD,
    };

    /* ====================================
       ORIGIN VALIDATION
       ==================================== */

    const forbidden = await request(
      validPayload,

      {
        headers: {
          Origin: 'https://example.invalid',
        },
      },
    );

    assert.equal(forbidden.status, 403);

    assert.equal(
      forbidden.data.error.code,

      'ORIGIN_NOT_ALLOWED',
    );

    /* ====================================
       CONTENT TYPE VALIDATION
       ==================================== */

    const wrongContentType = await request(
      validPayload,

      {
        headers: {
          'Content-Type': 'text/plain',
        },
      },
    );

    assert.equal(
      wrongContentType.status,

      415,
    );

    /* ====================================
       MALFORMED JSON
       ==================================== */

    const malformed = await request(
      null,

      {
        rawBody: '{"username":',
      },
    );

    assert.equal(malformed.status, 400);

    assert.equal(
      malformed.data.error.code,

      'INVALID_JSON',
    );

    /* ====================================
       OVERSIZED REQUEST
       ==================================== */

    const oversized = await request({
      username: '_actvt',

      password: 'a'.repeat(9000),
    });

    assert.equal(oversized.status, 413);

    /* ====================================
       STRICT REQUEST SCHEMA
       ==================================== */

    const invalid = await request({
      ...validPayload,

      role: 'admin',
    });

    assert.equal(invalid.status, 400);

    assert.equal(
      invalid.data.error.code,

      'INVALID_CREDENTIALS',
    );

    /* ====================================
       RESERVED USERNAME
       ==================================== */

    const reserved = await request({
      ...validPayload,

      username: '_ADMIN',
    });

    assert.equal(reserved.status, 409);

    assert.equal(
      reserved.data.error.code,

      'USERNAME_UNAVAILABLE',
    );

    assert.equal(
      await User.countDocuments(),

      0,
    );

    /* ====================================
       SUCCESSFUL REGISTRATION
       ==================================== */

    const created = await request(validPayload);

    assert.equal(created.status, 201);

    assert.equal(
      created.data.user.username,

      '_actvt',
    );

    assert.deepEqual(
      Object.keys(created.data.user).sort(),

      ['createdAt', 'id', 'username'],
    );

    assert.equal(
      created.headers.get('cache-control'),

      'no-store',
    );

    assert.equal(
      created.headers.get('set-cookie'),

      null,
    );

    assert.equal(
      created.headers.get('x-content-type-options'),

      'nosniff',
    );

    /* ====================================
       VERIFY DATABASE PERSISTENCE
       ==================================== */

    const user = await User.findOne({
      username: '_actvt',
    }).select('+passwordHash');

    assert.ok(user);

    assert.notEqual(
      user.passwordHash,

      TEST_PASSWORD,
    );

    assert.equal(
      await verifyPassword(
        user.passwordHash,

        TEST_PASSWORD,
      ),

      true,
    );

    assert.equal(
      await verifyPassword(
        user.passwordHash,

        'wrong-password',
      ),

      false,
    );

    assert.equal(
      JSON.stringify(created.data).includes(user.passwordHash),

      false,
    );

    assert.equal(
      JSON.stringify(created.data).includes(TEST_PASSWORD),

      false,
    );

    /* ====================================
       DUPLICATE REGISTRATION
       ==================================== */

    const duplicate = await request({
      ...validPayload,

      username: '_actvt',
    });

    assert.equal(duplicate.status, 409);

    assert.equal(
      duplicate.data.error.code,

      'USERNAME_UNAVAILABLE',
    );

    /* ====================================
       CONCURRENT REGISTRATION RACE
       ==================================== */

    const raceResults = await Promise.all([
      request({
        ...validPayload,

        username: '_racecase',
      }),

      request({
        ...validPayload,

        username: '_RACECASE',
      }),
    ]);

    assert.deepEqual(
      raceResults.map((result) => result.status).sort((a, b) => a - b),

      [201, 409],
    );

    assert.equal(
      await User.countDocuments({
        username: '_racecase',
      }),

      1,
    );

    /* ====================================
       RATE LIMITING
       ==================================== */

    let rateLimited = null;

    for (let attempt = 0; attempt < REGISTRATION_LIMIT.maxRequests; attempt += 1) {
      const response = await request({
        ...validPayload,

        username: '_admin',
      });

      if (response.status === 429) {
        rateLimited = response;

        break;
      }

      assert.equal(response.status, 409);
    }

    assert.ok(rateLimited);

    assert.equal(
      rateLimited.data.error.code,

      'RATE_LIMITED',
    );

    assert.ok(Number(rateLimited.headers.get('retry-after')) > 0);

    /* Only the two intended accounts exist. */

    assert.equal(
      await User.countDocuments(),

      2,
    );
  },
);
