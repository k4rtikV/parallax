import test from 'node:test';

import assert from 'node:assert/strict';

import Session, { SESSION_POLICY } from '../src/models/Session.js';

import {
  SESSION_COOKIE_NAME,
  createSessionToken,
  hashSessionToken,
  readSessionToken,
  setSessionCookie,
} from '../src/security/sessionToken.js';

test('generates unique 256-bit session tokens', () => {
  const tokens = Array.from(
    { length: 100 },

    () => createSessionToken(),
  );

  assert.equal(
    new Set(tokens).size,

    tokens.length,
  );

  for (const token of tokens) {
    assert.equal(token.length, 43);

    assert.equal(
      Buffer.from(token, 'base64url').length,

      32,
    );

    const hash = hashSessionToken(token);

    assert.match(hash, /^[a-f0-9]{64}$/);

    assert.notEqual(hash, token);

    assert.equal(
      hashSessionToken(token),

      hash,
    );
  }
});

test('rejects malformed session tokens', () => {
  const malformed = [
    null,
    undefined,
    '',
    'short-token',
    'a'.repeat(42),
    'a'.repeat(44),
    'a'.repeat(43),
    '+'.repeat(43),
    {},
    123456,
  ];

  for (const token of malformed) {
    assert.equal(
      hashSessionToken(token),

      null,
    );
  }
});

test('accepts only one valid session cookie', () => {
  const token = createSessionToken();

  assert.equal(
    readSessionToken({
      headers: {
        cookie: `other=value; ${SESSION_COOKIE_NAME}=${token}`,
      },
    }),

    token,
  );

  assert.equal(
    readSessionToken({
      headers: {
        cookie: `${SESSION_COOKIE_NAME}=${token}; ` + `${SESSION_COOKIE_NAME}=${token}`,
      },
    }),

    null,
  );

  assert.equal(
    readSessionToken({
      headers: {
        cookie: `${SESSION_COOKIE_NAME}=invalid`,
      },
    }),

    null,
  );

  assert.equal(
    readSessionToken({ headers: {} }),

    null,
  );
});

test('sets the intended development cookie attributes', () => {
  const token = createSessionToken();

  let captured;

  const response = {
    cookie(name, value, options) {
      captured = {
        name,

        value,

        options,
      };
    },
  };

  setSessionCookie(response, token);

  assert.equal(
    captured.name,

    SESSION_COOKIE_NAME,
  );

  assert.equal(captured.value, token);

  assert.deepEqual(
    captured.options,

    {
      httpOnly: true,

      secure: false,

      sameSite: 'strict',

      path: '/',

      maxAge: SESSION_POLICY.absoluteLifetimeMs,
    },
  );

  assert.equal(
    Object.hasOwn(
      captured.options,

      'domain',
    ),

    false,
  );
});

test('declares unique session indexes and hides token hashes', () => {
  const indexes = Session.schema.indexes();

  assert.ok(
    indexes.some(
      ([fields, options]) => fields.userId === 1 && fields.slot === 1 && options.unique === true,
    ),
  );

  assert.ok(indexes.some(([fields, options]) => fields.tokenHash === 1 && options.unique === true));

  assert.ok(indexes.some(([fields, options]) => fields.sessionId === 1 && options.unique === true));

  assert.ok(
    indexes.some(([fields, options]) => fields.expiresAt === 1 && options.expireAfterSeconds === 0),
  );

  assert.equal(
    Session.schema.path('tokenHash').options.select,

    false,
  );

  const tokenHash = hashSessionToken(createSessionToken());

  const session = new Session({
    tokenHash,
  });

  assert.equal(
    Object.hasOwn(
      session.toJSON(),

      'tokenHash',
    ),

    false,
  );

  assert.equal(
    Object.hasOwn(
      session.toObject(),

      'tokenHash',
    ),

    false,
  );
});
