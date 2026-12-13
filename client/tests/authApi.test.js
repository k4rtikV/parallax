import test from 'node:test';
import assert from 'node:assert/strict';

import { getIdentity, loginAccount, signupAccount, logoutAccount } from '../src/api/authApi.js';

const USER = {
  id: '0123456789abcdef01234567',
  username: '_apitest',
  createdAt: '2026-12-01T00:00:00.000Z',
};

const IDENTITY = {
  user: USER,

  session: {
    id: '01234567-1234-4123-8123-0123456789ab',
    expiresAt: '2026-12-20T00:00:00.000Z',
    absoluteExpiresAt: '2027-01-12T00:00:00.000Z',
  },
};

const CREDENTIALS = {
  username: '_apitest',
  password: 'parallax-api-test-password',
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}

/* ========================================
   SESSION RESTORATION
   ======================================== */

test('restores a valid authenticated identity', async (t) => {
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => jsonResponse(IDENTITY));

  assert.deepEqual(await getIdentity(), IDENTITY);

  const [url, options] = fetchMock.mock.calls[0].arguments;

  assert.equal(url, '/api/auth/me');
  assert.equal(options.method, 'GET');
  assert.equal(options.credentials, 'same-origin');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.body, undefined);

  assert.equal(Object.hasOwn(options.headers, 'Authorization'), false);
});

test('treats an explicit authentication failure as signed out', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    jsonResponse(
      {
        error: {
          code: 'AUTHENTICATION_REQUIRED',
        },
      },
      401,
    ),
  );

  assert.equal(await getIdentity(), null);
});

test('does not confuse database unavailability with logout', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    jsonResponse(
      {
        error: {
          code: 'DATABASE_UNAVAILABLE',
        },
      },
      503,
    ),
  );

  await assert.rejects(() => getIdentity(), {
    status: 503,
    code: 'DATABASE_UNAVAILABLE',
  });
});

test('rejects malformed authenticated identity responses', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    jsonResponse({
      user: { username: '_apitest' },
    }),
  );

  await assert.rejects(() => getIdentity(), { code: 'INVALID_IDENTITY' });
});

/* ========================================
   LOGIN
   ======================================== */

test('confirms login using the authenticated session endpoint', async (t) => {
  const responses = [jsonResponse({ user: USER }), jsonResponse(IDENTITY)];

  const fetchMock = t.mock.method(globalThis, 'fetch', async () => responses.shift());

  assert.deepEqual(await loginAccount(CREDENTIALS), IDENTITY);

  const calls = fetchMock.mock.calls;

  assert.equal(calls.length, 2);

  assert.equal(calls[0].arguments[0], '/api/auth/login');

  assert.equal(calls[0].arguments[1].method, 'POST');

  assert.deepEqual(JSON.parse(calls[0].arguments[1].body), CREDENTIALS);

  assert.equal(calls[1].arguments[0], '/api/auth/me');
});

test('does not accept login when the resulting session is invalid', async (t) => {
  const responses = [
    jsonResponse({ user: USER }),

    jsonResponse(
      {
        error: {
          code: 'AUTHENTICATION_REQUIRED',
        },
      },
      401,
    ),
  ];

  t.mock.method(globalThis, 'fetch', async () => responses.shift());

  await assert.rejects(() => loginAccount(CREDENTIALS), {
    code: 'SESSION_NOT_CONFIRMED',
  });
});

/* ========================================
   REGISTRATION
   ======================================== */

test('reports partial success when registration succeeds but login fails', async (t) => {
  const responses = [
    jsonResponse({ user: USER }, 201),

    jsonResponse(
      {
        error: {
          code: 'HASHING_BUSY',
        },
      },
      503,
    ),
  ];

  const fetchMock = t.mock.method(globalThis, 'fetch', async () => responses.shift());

  await assert.rejects(() => signupAccount(CREDENTIALS), {
    code: 'ACCOUNT_CREATED_LOGIN_FAILED',
  });

  assert.equal(fetchMock.mock.calls.length, 2);
});

test('registers then logs in and confirms the resulting session', async (t) => {
  const responses = [
    jsonResponse({ user: USER }, 201),
    jsonResponse({ user: USER }),
    jsonResponse(IDENTITY),
  ];

  const fetchMock = t.mock.method(globalThis, 'fetch', async () => responses.shift());

  assert.deepEqual(await signupAccount(CREDENTIALS), IDENTITY);

  assert.deepEqual(
    fetchMock.mock.calls.map((call) => call.arguments[0]),
    ['/api/auth/register', '/api/auth/login', '/api/auth/me'],
  );
});

/* ========================================
   LOGOUT
   ======================================== */

test('propagates logout failure without falsely reporting success', async (t) => {
  const fetchMock = t.mock.method(globalThis, 'fetch', async () =>
    jsonResponse(
      {
        error: {
          code: 'DATABASE_UNAVAILABLE',
        },
      },
      503,
    ),
  );

  await assert.rejects(() => logoutAccount(), {
    status: 503,
    code: 'DATABASE_UNAVAILABLE',
  });

  const [url, options] = fetchMock.mock.calls[0].arguments;

  assert.equal(url, '/api/auth/logout');
  assert.equal(options.method, 'POST');
  assert.equal(options.credentials, 'same-origin');
});
