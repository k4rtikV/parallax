import test from 'node:test';
import assert from 'node:assert/strict';

import User, { USER_STATUS, toPublicUser } from '../src/models/User.js';

import {
  isReservedUsername,
  canonicalizeUsername,
  isCanonicalRegistrableUsername,
} from '../src/security/usernamePolicy.js';

/*
 * Synthetic encoded hash fixture.
 * It represents the expected format only.
 * It is not an actual password-derived hash.
 */

const TEST_HASH = '$argon2id$v=19$m=65536,t=3,p=1$' + `${'A'.repeat(22)}$${'B'.repeat(43)}`;

function createUser(overrides = {}) {
  return new User({
    username: '_actvt',

    passwordHash: TEST_HASH,

    ...overrides,
  });
}

/* ========================================
   USERNAME VALIDATION
   ======================================== */

test('canonicalizes a valid username', async () => {
  const user = createUser({
    username: '  _ACTVT  ',
  });

  await user.validate();

  assert.equal(user.username, '_actvt');

  assert.equal(canonicalizeUsername('  _Kartik  '), '_kartik');
});

test('rejects malformed usernames', async () => {
  const invalidUsernames = [
    'actvt',
    '__actvt',
    '_user_name',
    '_ab',
    '_user-name',
    '_Kartik',
    `_${'a'.repeat(25)}`,
  ];

  for (const username of invalidUsernames) {
    const user = createUser({ username });

    await assert.rejects(() => user.validate(), { name: 'ValidationError' });
  }
});

test('rejects reserved usernames case-insensitively', async () => {
  const reserved = ['_ADMIN', '_System', '_parallax', '_Support', '_root'];

  for (const username of reserved) {
    assert.equal(isReservedUsername(username), true);

    const user = createUser({ username });

    await assert.rejects(() => user.validate(), { name: 'ValidationError' });
  }

  assert.equal(isReservedUsername('_actvt'), false);

  assert.equal(isCanonicalRegistrableUsername('_actvt'), true);
});

/* ========================================
   REQUIRED FIELDS
   ======================================== */

test('requires username and password hash', async () => {
  const missingUsername = new User({
    passwordHash: TEST_HASH,
  });

  const missingHash = new User({
    username: '_actvt',
  });

  await assert.rejects(() => missingUsername.validate(), { name: 'ValidationError' });

  await assert.rejects(() => missingHash.validate(), { name: 'ValidationError' });
});

/* ========================================
   PASSWORD HASH PROTECTION
   ======================================== */

test('rejects plaintext and unsupported hash formats', async () => {
  const invalidHashes = [
    'plaintext-password',
    'a'.repeat(64),
    '$2b$12$unsupported-bcrypt-hash',
    '$argon2i$v=19$m=65536,t=3,p=1$salt$hash',
  ];

  for (const passwordHash of invalidHashes) {
    const user = createUser({ passwordHash });

    await assert.rejects(() => user.validate(), { name: 'ValidationError' });
  }

  await createUser().validate();
});

/* ========================================
   ACCOUNT STATUS
   ======================================== */

test('defaults to active and rejects unknown account statuses', async () => {
  const user = createUser();

  assert.equal(user.status, USER_STATUS.ACTIVE);

  await user.validate();

  await createUser({
    status: USER_STATUS.DISABLED,
  }).validate();

  await assert.rejects(
    () =>
      createUser({
        status: 'administrator',
      }).validate(),

    { name: 'ValidationError' },
  );
});

/* ========================================
   STRICT MODEL STRUCTURE
   ======================================== */

test('rejects unexpected document fields', () => {
  assert.throws(
    () =>
      createUser({
        role: 'admin',
      }),

    { name: 'StrictModeError' },
  );
});

/* ========================================
   PRIVATE FIELD SERIALIZATION
   ======================================== */

test('does not serialize password hashes', () => {
  const user = createUser();

  assert.equal(user.passwordHash, TEST_HASH);

  assert.equal(Object.hasOwn(user.toJSON(), 'passwordHash'), false);

  assert.equal(Object.hasOwn(user.toObject(), 'passwordHash'), false);

  assert.equal(JSON.stringify(user).includes(TEST_HASH), false);
});

/* ========================================
   SAFE API REPRESENTATION
   ======================================== */

test('exposes only approved public account fields', () => {
  const createdAt = new Date();

  const user = createUser({ createdAt });

  const publicUser = toPublicUser(user);

  assert.deepEqual(publicUser, {
    id: String(user._id),

    username: '_actvt',

    createdAt,
  });
});

/* ========================================
   INDEX AND SCHEMA INVARIANTS
   ======================================== */

test('declares required username and hash protections', () => {
  const indexes = User.schema.indexes();

  const uniqueUsernameIndex = indexes.find(
    ([fields, options]) =>
      fields.username === 1 && options.unique === true && options.name === 'users_username_unique',
  );

  assert.ok(uniqueUsernameIndex);

  assert.equal(User.schema.path('username').options.immutable, true);

  assert.equal(User.schema.path('passwordHash').options.select, false);
});
