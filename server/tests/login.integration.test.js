import test from 'node:test';

import assert from 'node:assert/strict';

import { randomUUID } from 'node:crypto';

import { once } from 'node:events';

import mongoose from 'mongoose';

import { createApp } from '../src/app.js';

import { getUserModel } from '../src/models/User.js';

import { getSessionModel, SESSION_POLICY } from '../src/models/Session.js';

import { getAuthThrottleModel } from '../src/models/AuthThrottle.js';

import { hashPassword } from '../src/security/passwordService.js';

import { SESSION_COOKIE_NAME, hashSessionToken } from '../src/security/sessionToken.js';

import { issueSession, findActiveSession } from '../src/services/sessionService.js';

import { LOGIN_LIMITS, consumeAccountLoginAttempt } from '../src/services/throttleService.js';

import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';

const TEST_PASSWORD = 'parallax-login-integration-password';

test(
  'login enforces credentials, sessions, expiration and persistent throttling',

  { timeout: 90000 },

  async (t) => {
    assert.ok(process.env.MONGODB_URI);

    assert.equal(
      process.env.NODE_ENV,

      'development',
    );

    const databaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    let server;

    async function closeServer() {
      if (!server?.listening) return;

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

    /* ====================================
       SAFE TEST CLEANUP
       ==================================== */

    t.after(async () => {
      try {
        await closeServer();
      } finally {
        try {
          if (
            connection.readyState === 1 &&
            connection.name === databaseName &&
            /^parallax_test_[a-f0-9]{24}$/.test(databaseName)
          ) {
            const collections = ['users', 'sessions', 'authThrottle'];

            const results = await Promise.allSettled(
              collections.map(async (name) => {
                try {
                  await connection.db.collection(name).drop();
                } catch (error) {
                  /*
                   * A collection may not exist
                   * if setup failed early.
                   */

                  if (error.code !== 26) {
                    throw error;
                  }
                }
              }),
            );

            assert.ok(
              results.every((result) => result.status === 'fulfilled'),

              'Temporary collection cleanup failed.',
            );
          }
        } finally {
          await connection.close();
        }
      }
    });

    /* ====================================
       ISOLATED DATABASE AND MODELS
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

    assert.equal(
      connection.name,

      databaseName,
    );

    const User = getUserModel(connection);

    const Session = getSessionModel(connection);

    const AuthThrottle = getAuthThrottleModel(connection);

    await User.createIndexes();

    await Session.createIndexes();

    await AuthThrottle.createIndexes();

    /* ====================================
       FIXTURE ACCOUNTS
       ==================================== */

    const passwordHash = await hashPassword(TEST_PASSWORD);

    const account = await User.create({
      username: '_logintest',

      passwordHash,
    });

    await User.create({
      username: '_disabledtest',

      passwordHash,

      status: 'disabled',
    });

    const slotAccount = await User.create({
      username: '_slottest',

      passwordHash,
    });

    /* ====================================
       HTTP TEST SERVER
       ==================================== */

    async function startServer() {
      const app = createApp({
        userModel: User,

        databaseConnected: () => connection.readyState === 1,
      });

      server = app.listen(
        0,

        '127.0.0.1',
      );

      await once(server, 'listening');
    }

    await startServer();

    async function login(
      username,

      password = TEST_PASSWORD,

      headers = {},
    ) {
      const { port } = server.address();

      const response = await fetch(
        `http://127.0.0.1:${port}/api/auth/login`,

        {
          method: 'POST',

          headers: {
            Origin: DEVELOPMENT_ORIGIN,

            'Content-Type': 'application/json',

            ...headers,
          },

          body: JSON.stringify({
            username,

            password,
          }),
        },
      );

      return {
        status: response.status,

        headers: response.headers,

        data: await response.json(),
      };
    }

    function extractCookie(response) {
      const cookie = response.headers.get('set-cookie');

      assert.ok(cookie);

      assert.match(cookie, /;\s*HttpOnly/i);

      assert.match(
        cookie,

        /;\s*SameSite=Strict/i,
      );

      assert.doesNotMatch(
        cookie,

        /;\s*Secure(?:;|$)/i,
      );

      assert.doesNotMatch(
        cookie,

        /;\s*Domain=/i,
      );

      const pair = cookie.split(';')[0];

      const prefix = `${SESSION_COOKIE_NAME}=`;

      assert.ok(pair.startsWith(prefix));

      const token = pair.slice(prefix.length);

      assert.ok(hashSessionToken(token));

      return { pair, token };
    }

    /* ====================================
       UNAUTHORIZED REQUEST ORIGIN
       ==================================== */

    const forbidden = await login(
      '_logintest',

      TEST_PASSWORD,

      {
        Origin: 'https://example.invalid',
      },
    );

    assert.equal(forbidden.status, 403);

    assert.equal(
      forbidden.headers.get('set-cookie'),

      null,
    );

    /* ====================================
       GENERIC LOGIN FAILURES
       ==================================== */

    const incorrect = await login(
      '_logintest',

      'wrong-password',
    );

    const missing = await login('_doesnotexist');

    const disabled = await login('_disabledtest');

    for (const result of [incorrect, missing, disabled]) {
      assert.equal(result.status, 401);

      assert.deepEqual(
        result.data,

        {
          error: {
            code: 'INVALID_CREDENTIALS',

            message: 'Incorrect username or password.',
          },
        },
      );

      assert.equal(
        result.headers.get('set-cookie'),

        null,
      );
    }

    assert.equal(
      await Session.countDocuments(),

      0,
    );

    /* ====================================
       SUCCESSFUL REAL LOGIN
       ==================================== */

    const successful = await login('_LOGINTEST');

    assert.equal(successful.status, 200);

    assert.equal(
      successful.data.user.username,

      '_logintest',
    );

    assert.deepEqual(
      Object.keys(successful.data.user).sort(),

      ['createdAt', 'id', 'username'],
    );

    assert.equal(
      successful.headers.get('cache-control'),

      'no-store',
    );

    const first = extractCookie(successful);

    const stored = await Session.findOne({
      userId: account._id,
    }).select('+tokenHash');

    assert.ok(stored);

    assert.equal(
      stored.tokenHash,

      hashSessionToken(first.token),
    );

    assert.notEqual(
      stored.tokenHash,

      first.token,
    );

    assert.equal(
      stored.expiresAt.getTime() - stored.createdAt.getTime(),

      SESSION_POLICY.idleLifetimeMs,
    );

    assert.equal(
      stored.absoluteExpiresAt.getTime() - stored.createdAt.getTime(),

      SESSION_POLICY.absoluteLifetimeMs,
    );

    assert.equal(
      JSON.stringify(successful.data).includes(first.token),

      false,
    );

    assert.equal(
      JSON.stringify(successful.data).includes(passwordHash),

      false,
    );

    assert.ok(
      await findActiveSession(
        first.token,

        Session,
      ),
    );

    /* ====================================
       SESSION ROTATION
       ==================================== */

    const rotated = await login(
      '_logintest',

      TEST_PASSWORD,

      { Cookie: first.pair },
    );

    assert.equal(rotated.status, 200);

    const second = extractCookie(rotated);

    assert.notEqual(
      second.token,

      first.token,
    );

    assert.equal(
      await findActiveSession(
        first.token,

        Session,
      ),

      null,
    );

    const active = await findActiveSession(
      second.token,

      Session,
    );

    assert.ok(active);

    assert.notEqual(
      active.sessionId,

      stored.sessionId,
    );

    assert.equal(
      await Session.countDocuments({
        userId: account._id,
      }),

      1,
    );

    /* ====================================
       CONCURRENT SESSION LIMIT
       ==================================== */

    const slotResults = await Promise.allSettled(
      Array.from(
        {
          length: SESSION_POLICY.maxSessions + 1,
        },

        () =>
          issueSession(
            slotAccount._id,

            null,

            Session,
          ),
      ),
    );

    const claimed = slotResults.filter((result) => result.status === 'fulfilled');

    const refused = slotResults.filter((result) => result.status === 'rejected');

    assert.equal(
      claimed.length,

      SESSION_POLICY.maxSessions,
    );

    assert.equal(refused.length, 1);

    assert.equal(
      refused[0].reason.code,

      'SESSION_LIMIT_REACHED',
    );

    assert.equal(
      await Session.countDocuments({
        userId: slotAccount._id,
      }),

      SESSION_POLICY.maxSessions,
    );

    const atLimit = await login('_slottest');

    assert.equal(atLimit.status, 409);

    assert.equal(
      atLimit.data.error.code,

      'SESSION_LIMIT_REACHED',
    );

    assert.equal(
      atLimit.headers.get('set-cookie'),

      null,
    );

    /* ====================================
       EXPIRATION AND SLOT REUSE
       ==================================== */

    const expiredToken = claimed[0].value;

    await Session.updateOne(
      {
        tokenHash: hashSessionToken(expiredToken),
      },

      {
        $set: {
          expiresAt: new Date(Date.now() - 1000),
        },
      },
    );

    assert.equal(
      await findActiveSession(
        expiredToken,

        Session,
      ),

      null,
    );

    const replacement = await login('_slottest');

    assert.equal(replacement.status, 200);

    assert.equal(
      await Session.countDocuments({
        userId: slotAccount._id,
      }),

      SESSION_POLICY.maxSessions,
    );

    /* ====================================
       ABSOLUTE EXPIRATION
       ==================================== */

    await Session.updateOne(
      {
        tokenHash: hashSessionToken(second.token),
      },

      {
        $set: {
          absoluteExpiresAt: new Date(Date.now() - 1000),
        },
      },
    );

    assert.equal(
      await findActiveSession(
        second.token,

        Session,
      ),

      null,
    );

    /* ====================================
       ATOMIC THROTTLING UNDER CONCURRENCY
       ==================================== */

    const attempts = await Promise.allSettled(
      Array.from(
        {
          length: LOGIN_LIMITS.accountAttempts + 4,
        },

        () =>
          consumeAccountLoginAttempt(
            '_throttlerace',

            AuthThrottle,
          ),
      ),
    );

    assert.equal(
      attempts.filter((result) => result.status === 'fulfilled').length,

      LOGIN_LIMITS.accountAttempts,
    );

    const limitedAttempts = attempts.filter((result) => result.status === 'rejected');

    assert.equal(
      limitedAttempts.length,

      4,
    );

    for (const result of limitedAttempts) {
      assert.equal(
        result.reason.code,

        'LOGIN_RATE_LIMITED',
      );
    }

    /* ====================================
       PERSISTENCE ACROSS APP RECREATION
       ==================================== */

    let rateLimited = null;

    for (let attempt = 0; attempt <= LOGIN_LIMITS.accountAttempts; attempt += 1) {
      const result = await login(
        '_logintest',

        'wrong-password',
      );

      if (result.status === 429) {
        rateLimited = result;

        break;
      }

      assert.equal(result.status, 401);
    }

    assert.ok(rateLimited);

    assert.ok(Number(rateLimited.headers.get('retry-after')) > 0);

    await closeServer();

    await startServer();

    const stillLimited = await login('_LOGINTEST');

    assert.equal(
      stillLimited.status,

      429,
    );

    assert.equal(
      stillLimited.data.error.code,

      'LOGIN_RATE_LIMITED',
    );

    assert.equal(
      stillLimited.headers.get('set-cookie'),

      null,
    );
  },
);
