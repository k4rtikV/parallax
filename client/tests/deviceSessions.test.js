import test from 'node:test';
import assert from 'node:assert/strict';

import {
  listSessions,
  revokeSession,
  logoutAllSessions,
  ensureCurrentIdentity,
} from '../src/api/authApi.js';

const CURRENT_ID = '01234567-1234-4123-8123-0123456789ab';

const OTHER_ID = 'abcdef01-1234-4123-8123-0123456789ab';

const USER = {
  id: '0123456789abcdef01234567',
  username: '_apitest',
  createdAt: '2026-12-01T00:00:00.000Z',
};

const CURRENT_SESSION = {
  id: CURRENT_ID,
  current: true,
  createdAt: '2026-12-01T00:00:00.000Z',
  lastActivityAt: '2026-12-13T00:00:00.000Z',
  expiresAt: '2026-12-20T00:00:00.000Z',
  absoluteExpiresAt: '2026-12-31T00:00:00.000Z',
};

const OTHER_SESSION = {
  ...CURRENT_SESSION,
  id: OTHER_ID,
  current: false,
};

const IDENTITY = {
  user: USER,

  session: {
    id: CURRENT_ID,
    expiresAt: CURRENT_SESSION.expiresAt,
    absoluteExpiresAt: CURRENT_SESSION.absoluteExpiresAt,
  },
};

function jsonResponse(data, status = 200) {
  return new Response(
    JSON.stringify(data),

    {
      status,

      headers: {
        'Content-Type': 'application/json',
      },
    },
  );
}

/* ========================================
   SESSION LIST
   ======================================== */

test('returns the current session first and excludes unexpected fields', async (t) => {
  const fetchMock = t.mock.method(
    globalThis,
    'fetch',

    async () =>
      jsonResponse({
        sessions: [
          OTHER_SESSION,

          {
            ...CURRENT_SESSION,

            unexpectedField: 'private-fixture',
          },
        ],
      }),
  );

  const sessions = await listSessions(CURRENT_ID);

  assert.deepEqual(
    sessions,

    [CURRENT_SESSION, OTHER_SESSION],
  );

  assert.equal(
    fetchMock.mock.calls[0].arguments[0],

    '/api/auth/sessions',
  );

  assert.equal(
    fetchMock.mock.calls[0].arguments[1].credentials,

    'same-origin',
  );
});

test('rejects a session list from a different authenticated session', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',

    async () =>
      jsonResponse({
        sessions: [
          {
            ...OTHER_SESSION,
            current: true,
          },
        ],
      }),
  );

  await assert.rejects(
    () => listSessions(CURRENT_ID),

    {
      code: 'SESSION_CHANGED',
    },
  );
});

test('rejects malformed and duplicate session records', async (t) => {
  const responses = [
    jsonResponse({
      sessions: [CURRENT_SESSION, CURRENT_SESSION],
    }),

    jsonResponse({
      sessions: [
        {
          ...CURRENT_SESSION,
          expiresAt: 'invalid-date',
        },
      ],
    }),
  ];

  t.mock.method(
    globalThis,
    'fetch',

    async () => responses.shift(),
  );

  for (let index = 0; index < 2; index += 1) {
    await assert.rejects(
      () => listSessions(CURRENT_ID),

      {
        code: 'INVALID_SESSION_RESPONSE',
      },
    );
  }
});

/* ========================================
   INDIVIDUAL REVOCATION
   ======================================== */

test('revokes a session using the correct endpoint and method', async (t) => {
  const fetchMock = t.mock.method(
    globalThis,
    'fetch',

    async () =>
      jsonResponse({
        currentSessionRevoked: false,
      }),
  );

  assert.deepEqual(
    await revokeSession(OTHER_ID),

    {
      currentSessionRevoked: false,
    },
  );

  const [url, options] = fetchMock.mock.calls[0].arguments;

  assert.equal(
    url,

    `/api/auth/sessions/${OTHER_ID}`,
  );

  assert.equal(
    options.method,

    'DELETE',
  );
});

test('rejects invalid session identifiers before making a request', async (t) => {
  const fetchMock = t.mock.method(
    globalThis,
    'fetch',

    async () => jsonResponse({}),
  );

  await assert.rejects(
    () => revokeSession('../logout-all'),

    {
      code: 'INVALID_SESSION_ID',
    },
  );

  assert.equal(
    fetchMock.mock.calls.length,

    0,
  );
});

/* ========================================
   LOGOUT ALL
   ======================================== */

test('logs out all sessions using the correct endpoint', async (t) => {
  const fetchMock = t.mock.method(
    globalThis,
    'fetch',

    async () =>
      jsonResponse({
        revokedCount: 3,
      }),
  );

  assert.deepEqual(
    await logoutAllSessions(),

    {
      revokedCount: 3,
    },
  );

  const [url, options] = fetchMock.mock.calls[0].arguments;

  assert.equal(
    url,

    '/api/auth/logout-all',
  );

  assert.equal(
    options.method,

    'POST',
  );
});

test('rejects an invalid logout-all response', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',

    async () =>
      jsonResponse({
        revokedCount: -1,
      }),
  );

  await assert.rejects(
    () => logoutAllSessions(),

    {
      code: 'INVALID_SESSION_RESPONSE',
    },
  );
});

/* ========================================
   STALE IDENTITY PROTECTION
   ======================================== */

test('confirms identity and rejects stale or missing authenticated sessions', async (t) => {
  const responses = [
    jsonResponse(IDENTITY),

    jsonResponse({
      ...IDENTITY,

      session: {
        ...IDENTITY.session,
        id: OTHER_ID,
      },
    }),

    jsonResponse(
      {
        error: {
          code: 'AUTHENTICATION_REQUIRED',
        },
      },
      401,
    ),
  ];

  t.mock.method(
    globalThis,
    'fetch',

    async () => responses.shift(),
  );

  assert.deepEqual(
    await ensureCurrentIdentity(IDENTITY),

    IDENTITY,
  );

  await assert.rejects(
    () => ensureCurrentIdentity(IDENTITY),

    {
      code: 'SESSION_CHANGED',
    },
  );

  await assert.rejects(
    () => ensureCurrentIdentity(IDENTITY),

    {
      code: 'SESSION_CHANGED',
    },
  );
});
