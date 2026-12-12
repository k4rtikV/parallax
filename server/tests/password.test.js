import test from 'node:test';

import assert from 'node:assert/strict';

import {
  hashPassword,
  verifyPassword,
  PASSWORD_HASH_POLICY,
} from '../src/security/passwordService.js';

const TEST_PASSWORD = '  parallax-test-passphrase-🔒  ';

/* ========================================
   HASH GENERATION AND VERIFICATION
   ======================================== */

test('generates a valid Argon2id hash and verifies the password', async () => {
  const hash = await hashPassword(TEST_PASSWORD);

  assert.match(
    hash,

    /^\$argon2id\$v=19\$m=65536,t=3,p=1\$/,
  );

  assert.notEqual(hash, TEST_PASSWORD);

  assert.equal(
    await verifyPassword(
      hash,

      TEST_PASSWORD,
    ),

    true,
  );

  assert.equal(
    await verifyPassword(
      hash,

      'incorrect-password',
    ),

    false,
  );

  /*
   * Spaces are part of the password.
   */

  assert.equal(
    await verifyPassword(
      hash,

      TEST_PASSWORD.trim(),
    ),

    false,
  );
});

/* ========================================
   RANDOM SALT GENERATION
   ======================================== */

test('generates different salts for identical passwords', async () => {
  const first = await hashPassword(TEST_PASSWORD);

  const second = await hashPassword(TEST_PASSWORD);

  assert.notEqual(first, second);

  const firstSalt = first.split('$')[4];

  const secondSalt = second.split('$')[4];

  assert.notEqual(firstSalt, secondSalt);

  assert.equal(
    Buffer.from(firstSalt, 'base64').length,

    PASSWORD_HASH_POLICY.saltLength,
  );

  assert.equal(
    Buffer.from(
      first.split('$')[5],

      'base64',
    ).length,

    PASSWORD_HASH_POLICY.hashLength,
  );
});

/* ========================================
   INVALID PASSWORD INPUT
   ======================================== */

test('rejects invalid password input before hashing', async () => {
  const invalidPasswords = [
    '',

    'a'.repeat(14),

    'a'.repeat(129),

    '\ud800'.repeat(15),

    null,

    123456789012345,
  ];

  for (const password of invalidPasswords) {
    await assert.rejects(
      () => hashPassword(password),

      {
        code: 'INVALID_PASSWORD',
      },
    );
  }
});

/* ========================================
   UNSUPPORTED HASH PARAMETERS
   ======================================== */

test('rejects unsupported or malformed stored hashes', async () => {
  const invalidHashes = [
    'plaintext',

    '$argon2i$v=19$m=65536,t=3,p=1$salt$hash',

    '$argon2id$v=19$m=999999999,t=999999,p=1$salt$hash',
  ];

  for (const hash of invalidHashes) {
    await assert.rejects(
      () =>
        verifyPassword(
          hash,

          TEST_PASSWORD,
        ),

      /Unsupported stored password hash format/,
    );
  }
});

/* ========================================
   CONCURRENCY PROTECTION
   ======================================== */

test('bounds concurrent hashing and releases slots after completion', async () => {
  const results = await Promise.allSettled([
    hashPassword(TEST_PASSWORD),

    hashPassword(TEST_PASSWORD),

    hashPassword(TEST_PASSWORD),
  ]);

  const successful = results.filter((result) => result.status === 'fulfilled');

  const rejected = results.filter((result) => result.status === 'rejected');

  assert.equal(successful.length, 2);

  assert.equal(rejected.length, 1);

  assert.equal(
    rejected[0].reason.code,

    'HASHING_BUSY',
  );

  /*
   * Ensure the limiter is not permanently
   * locked after earlier operations finish.
   */

  const hash = await hashPassword(TEST_PASSWORD);

  assert.equal(
    await verifyPassword(
      hash,

      TEST_PASSWORD,
    ),

    true,
  );
});
