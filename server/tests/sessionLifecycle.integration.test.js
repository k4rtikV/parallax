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

import { renewSessionActivity } from '../src/services/sessionLifecycleService.js';

import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';

const TEST_PASSWORD = 'parallax-lifecycle-test-password';

const DAY = 24 * 60 * 60 * 1000;

test(
  'protected routes enforce session ownership, expiry and revocation',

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
            assert.equal(
              connection.readyState,
              1,

              'Temporary collections require cleanup.',
            );

            assert.equal(connection.name, databaseName);

            assert.match(
              databaseName,

              /^parallax_test_[a-f0-9]{24}$/,
            );

            const results = await Promise.allSettled(
              ['users', 'sessions', 'authThrottle'].map(async (name) => {
                try {
                  await connection.db.collection(name).drop();
                } catch (error) {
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
       DATABASE SETUP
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

    assert.equal(connection.name, databaseName);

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

    const firstAccount = await User.create({
      username: '_lifecycleone',

      passwordHash,
    });

    const secondAccount = await User.create({
      username: '_lifecycletwo',

      passwordHash,
    });

    /* ====================================
       TEST HTTP SERVER
       ==================================== */

    const app = createApp({
      userModel: User,

      databaseConnected: () => databaseAvailable && connection.readyState === 1,
    });

    server = app.listen(
      0,

      '127.0.0.1',
    );

    await once(server, 'listening');

    const { port } = server.address();

    const baseUrl = `http://127.0.0.1:${port}/api/auth`;

    async function request(
      path,

      {
        method = 'GET',

        token = null,

        origin = DEVELOPMENT_ORIGIN,

        payload,

        headers = {},
      } = {},
    ) {
      const requestHeaders = {
        ...headers,
      };

      if (origin !== null) {
        requestHeaders.Origin = origin;
      }

      if (token) {
        requestHeaders.Cookie = `${SESSION_COOKIE_NAME}=${token}`;
      }

      if (payload !== undefined) {
        requestHeaders['Content-Type'] = 'application/json';
      }

      const response = await fetch(
        `${baseUrl}${path}`,

        {
          method,

          headers: requestHeaders,

          body: payload === undefined ? undefined : JSON.stringify(payload),
        },
      );

      return {
        status: response.status,

        headers: response.headers,

        data: await response.json(),
      };
    }

    /* ====================================
       CREATE INDEPENDENT SESSIONS
       ==================================== */

    const firstToken = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    const secondToken = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    const foreignToken = await issueSession(
      secondAccount._id,

      null,

      Session,
    );

    const secondSession = await findActiveSession(
      secondToken,

      Session,
    );

    const foreignSession = await findActiveSession(
      foreignToken,

      Session,
    );

    assert.ok(secondSession);

    assert.ok(foreignSession);

    /* ====================================
       MISSING AND INVALID CREDENTIALS
       ==================================== */

    const anonymous = await request('/me');

    assert.equal(
      anonymous.status,

      401,
    );

    assert.equal(
      anonymous.data.error.code,

      'AUTHENTICATION_REQUIRED',
    );

    const malformed = await request('/me', {
      token: 'invalid-token',
    });

    assert.equal(
      malformed.status,

      401,
    );

    const ambiguous = await request('/me', {
      headers: {
        Cookie: `${SESSION_COOKIE_NAME}=${firstToken}; ` + `${SESSION_COOKIE_NAME}=${secondToken}`,
      },
    });

    assert.equal(
      ambiguous.status,

      401,
    );

    /* ====================================
       VALID AUTHENTICATED IDENTITY
       ==================================== */

    const me = await request('/me', {
      token: firstToken,

      origin: null,
    });

    assert.equal(me.status, 200);

    assert.equal(
      me.data.user.id,

      String(firstAccount._id),
    );

    assert.equal(
      me.data.user.username,

      '_lifecycleone',
    );

    assert.deepEqual(
      Object.keys(me.data.user).sort(),

      ['createdAt', 'id', 'username'],
    );

    assert.equal(
      me.headers.get('cache-control'),

      'no-store',
    );

    const firstSessionId = me.data.session.id;

    /* ====================================
       READ REQUEST ORIGIN SECURITY
       ==================================== */

    const foreignOrigin = await request('/me', {
      token: firstToken,

      origin: 'https://example.invalid',
    });

    assert.equal(
      foreignOrigin.status,

      403,
    );

    const crossSite = await request('/me', {
      token: firstToken,

      origin: null,

      headers: {
        'Sec-Fetch-Site': 'cross-site',
      },
    });

    assert.equal(
      crossSite.status,

      403,
    );

    /* ====================================
       SESSION LIST OWNERSHIP
       ==================================== */

    const listed = await request('/sessions', {
      token: firstToken,
    });

    assert.equal(
      listed.status,

      200,
    );

    assert.equal(
      listed.data.sessions.length,

      2,
    );

    assert.equal(
      listed.data.sessions.filter((session) => session.current).length,

      1,
    );

    assert.ok(
      listed.data.sessions.some((session) => session.id === firstSessionId && session.current),
    );

    assert.equal(
      listed.data.sessions.some((session) => session.id === foreignSession.sessionId),

      false,
    );

    for (const session of listed.data.sessions) {
      assert.deepEqual(
        Object.keys(session).sort(),

        ['absoluteExpiresAt', 'createdAt', 'current', 'expiresAt', 'id', 'lastActivityAt'],
      );
    }

    /* ====================================
       ACCOUNT SWITCH PROTECTION
       ==================================== */

    const switchAccount = await request('/login', {
      method: 'POST',

      token: firstToken,

      payload: {
        username: '_lifecycletwo',

        password: TEST_PASSWORD,
      },
    });

    assert.equal(
      switchAccount.status,

      409,
    );

    assert.equal(
      switchAccount.data.error.code,

      'ACCOUNT_SWITCH_REQUIRES_LOGOUT',
    );

    assert.equal(
      switchAccount.headers.get('set-cookie'),

      null,
    );

    /* ====================================
       INACTIVITY RENEWAL
       ==================================== */

    const previousActivity = new Date(Date.now() - DAY);

    const previousExpiry = new Date(Date.now() + DAY);

    await Session.updateOne(
      {
        tokenHash: hashSessionToken(firstToken),
      },

      {
        $set: {
          lastActivityAt: previousActivity,

          expiresAt: previousExpiry,
        },
      },
    );

    const renewed = await request('/me', {
      token: firstToken,
    });

    assert.equal(
      renewed.status,

      200,
    );

    const renewedSession = await findActiveSession(
      firstToken,

      Session,
    );

    assert.ok(renewedSession.lastActivityAt > previousActivity);

    assert.ok(renewedSession.expiresAt > previousExpiry);

    assert.equal(
      renewedSession.expiresAt.getTime() - renewedSession.lastActivityAt.getTime(),

      SESSION_POLICY.idleLifetimeMs,
    );

    /* ====================================
       ABSOLUTE LIFETIME CAP
       ==================================== */

    const absoluteCap = new Date(Date.now() + 2 * DAY);

    await Session.updateOne(
      {
        tokenHash: hashSessionToken(firstToken),
      },

      {
        $set: {
          lastActivityAt: previousActivity,

          expiresAt: previousExpiry,

          absoluteExpiresAt: absoluteCap,
        },
      },
    );

    const capped = await request('/me', {
      token: firstToken,
    });

    assert.equal(capped.status, 200);

    assert.equal(
      capped.data.session.expiresAt,

      absoluteCap.toISOString(),
    );

    /* ====================================
       CROSS-ACCOUNT SESSION REVOCATION
       ==================================== */

    const forbiddenRevoke = await request(
      `/sessions/${foreignSession.sessionId}`,

      {
        method: 'DELETE',

        token: firstToken,
      },
    );

    assert.equal(
      forbiddenRevoke.status,

      404,
    );

    assert.ok(
      await findActiveSession(
        foreignToken,

        Session,
      ),
    );

    /* ====================================
       INVALID SESSION IDENTIFIER
       ==================================== */

    const invalidId = await request(
      '/sessions/not-a-uuid',

      {
        method: 'DELETE',

        token: firstToken,
      },
    );

    assert.equal(
      invalidId.status,

      400,
    );

    /* ====================================
       REVOKE ANOTHER OWNED SESSION
       ==================================== */

    const revoked = await request(
      `/sessions/${secondSession.sessionId}`,

      {
        method: 'DELETE',

        token: firstToken,
      },
    );

    assert.equal(
      revoked.status,

      200,
    );

    assert.equal(
      revoked.data.currentSessionRevoked,

      false,
    );

    assert.equal(
      revoked.headers.get('set-cookie'),

      null,
    );

    const revokedAccess = await request('/me', {
      token: secondToken,
    });

    assert.equal(
      revokedAccess.status,

      401,
    );

    /* ====================================
       STALE RENEWAL CANNOT RESURRECT
       A REVOKED SESSION
       ==================================== */

    secondSession.lastActivityAt = previousActivity;

    assert.equal(
      await renewSessionActivity(
        secondSession,

        secondToken,

        Session,
      ),

      null,
    );

    /* ====================================
       EXPIRED SESSION REJECTION
       ==================================== */

    const expiredToken = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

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

    const expired = await request('/me', {
      token: expiredToken,
    });

    assert.equal(
      expired.status,

      401,
    );

    const absoluteExpiredToken = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    await Session.updateOne(
      {
        tokenHash: hashSessionToken(absoluteExpiredToken),
      },

      {
        $set: {
          absoluteExpiresAt: new Date(Date.now() - 1000),
        },
      },
    );

    const absoluteExpired = await request('/me', {
      token: absoluteExpiredToken,
    });

    assert.equal(
      absoluteExpired.status,

      401,
    );

    /* ====================================
       LOGOUT ORIGIN PROTECTION
       ==================================== */

    const forbiddenLogout = await request('/logout', {
      method: 'POST',

      token: firstToken,

      origin: null,
    });

    assert.equal(
      forbiddenLogout.status,

      403,
    );

    assert.ok(
      await findActiveSession(
        firstToken,

        Session,
      ),
    );

    /* ====================================
       FAILED DATABASE REVOCATION
       ==================================== */

    databaseAvailable = false;

    const unavailable = await request('/logout', {
      method: 'POST',

      token: firstToken,
    });

    assert.equal(
      unavailable.status,

      503,
    );

    assert.equal(
      unavailable.headers.get('set-cookie'),

      null,
    );

    databaseAvailable = true;

    /* ====================================
       SUCCESSFUL LOGOUT
       ==================================== */

    const logout = await request('/logout', {
      method: 'POST',

      token: firstToken,
    });

    assert.equal(logout.status, 200);

    assert.match(
      logout.headers.get('set-cookie'),

      /^parallax_session=;/,
    );

    assert.match(
      logout.headers.get('set-cookie'),

      /Expires=Thu, 01 Jan 1970/i,
    );

    assert.equal(
      (
        await request('/me', {
          token: firstToken,
        })
      ).status,

      401,
    );

    /* Repeated logout is harmless. */

    assert.equal(
      (
        await request('/logout', {
          method: 'POST',

          token: firstToken,
        })
      ).status,

      200,
    );

    /* ====================================
       REVOKE CURRENT SESSION BY ID
       ==================================== */

    const currentToken = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    const currentSession = await findActiveSession(
      currentToken,

      Session,
    );

    const selfRevoke = await request(
      `/sessions/${currentSession.sessionId}`,

      {
        method: 'DELETE',

        token: currentToken,
      },
    );

    assert.equal(
      selfRevoke.status,

      200,
    );

    assert.equal(
      selfRevoke.data.currentSessionRevoked,

      true,
    );

    assert.ok(selfRevoke.headers.get('set-cookie'));

    assert.equal(
      await findActiveSession(
        currentToken,

        Session,
      ),

      null,
    );

    /* ====================================
       LOGOUT ALL
       ==================================== */

    const allTokenA = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    const allTokenB = await issueSession(
      firstAccount._id,

      null,

      Session,
    );

    const logoutAll = await request('/logout-all', {
      method: 'POST',

      token: allTokenA,
    });

    assert.equal(
      logoutAll.status,

      200,
    );

    assert.ok(logoutAll.data.revokedCount >= 2);

    assert.ok(logoutAll.headers.get('set-cookie'));

    assert.equal(
      await Session.countDocuments({
        userId: firstAccount._id,
      }),

      0,
    );

    for (const token of [allTokenA, allTokenB]) {
      assert.equal(
        (await request('/me', { token })).status,

        401,
      );
    }

    /* Other accounts remain unaffected. */

    assert.equal(
      (
        await request('/me', {
          token: foreignToken,
        })
      ).status,

      200,
    );

    /* ====================================
       DISABLED ACCOUNT PROTECTION
       ==================================== */

    await User.updateOne(
      {
        _id: secondAccount._id,
      },

      {
        $set: {
          status: 'disabled',
        },
      },
    );

    const disabled = await request('/me', {
      token: foreignToken,
    });

    assert.equal(
      disabled.status,

      401,
    );

    /*
     * Disabled accounts must still be able
     * to dispose of their existing cookie
     * and revoke its session.
     */

    const disabledLogout = await request('/logout', {
      method: 'POST',

      token: foreignToken,
    });

    assert.equal(
      disabledLogout.status,

      200,
    );

    assert.equal(
      await findActiveSession(
        foreignToken,

        Session,
      ),

      null,
    );
  },
);
