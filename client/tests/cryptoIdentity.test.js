import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createCryptoIdentity,
  getMetadataKey,
  getOwnershipLockName,
  readCryptoIdentity,
  saveCryptoIdentity,
  validateCryptoPassphrase,
} from '../src/crypto/cryptoIdentity.js';

import { acquireCryptoOwnership } from '../src/crypto/cryptoOwnership.js';

const ACCOUNT_A = '0123456789abcdef01234567';

const ACCOUNT_B = 'abcdef0123456789abcdef01';

/*
 * Synthetic public-key fixtures.
 * No actual cryptographic secrets.
 */

const KEYS = {
  ed25519: 'A'.repeat(43),

  curve25519: 'B'.repeat(43),
};

function createStorage() {
  const records = new Map();

  return {
    getItem(key) {
      return records.get(key) ?? null;
    },

    setItem(key, value) {
      records.set(key, String(value));
    },
  };
}

function createMockLocks() {
  const held = new Set();

  return {
    async request(name, options, callback) {
      assert.equal(options.mode, 'exclusive');

      assert.equal(options.ifAvailable, true);

      if (held.has(name)) {
        return callback(null);
      }

      held.add(name);

      try {
        return await callback({ name });
      } finally {
        held.delete(name);
      }
    },
  };
}

/* ========================================
   CRYPTOGRAPHIC IDENTITY
   ======================================== */

test('creates unique devices and account-isolated stores', () => {
  const first = createCryptoIdentity(ACCOUNT_A);

  const second = createCryptoIdentity(ACCOUNT_A);

  const third = createCryptoIdentity(ACCOUNT_B);

  assert.notEqual(first.deviceId, second.deviceId);

  assert.notEqual(first.storeName, second.storeName);

  assert.notEqual(first.storeName, third.storeName);

  assert.notEqual(first.userId, third.userId);

  assert.notEqual(getMetadataKey(ACCOUNT_A), getMetadataKey(ACCOUNT_B));

  assert.notEqual(getOwnershipLockName(ACCOUNT_A), getOwnershipLockName(ACCOUNT_B));
});

test('rejects invalid account identifiers', () => {
  for (const value of [null, '', '_actvt', '../another-account', 'x'.repeat(24)]) {
    assert.throws(() => createCryptoIdentity(value));
  }
});

/* ========================================
   PUBLIC METADATA
   ======================================== */

test('stores public metadata without unexpected sensitive fields', () => {
  const storage = createStorage();

  const identity = {
    ...createCryptoIdentity(ACCOUNT_A),

    keys: KEYS,

    passphrase: 'synthetic-secret-fixture',

    privateKey: 'private-key-fixture',
  };

  const saved = saveCryptoIdentity(
    ACCOUNT_A,

    identity,

    storage,
  );

  const restored = readCryptoIdentity(
    ACCOUNT_A,

    storage,
  );

  assert.deepEqual(restored, saved);

  assert.equal(Object.hasOwn(restored, 'passphrase'), false);

  assert.equal(Object.hasOwn(restored, 'privateKey'), false);

  assert.equal(readCryptoIdentity(ACCOUNT_B, storage), null);

  assert.equal(
    storage.getItem(getMetadataKey(ACCOUNT_A)).includes('synthetic-secret-fixture'),
    false,
  );
});

test('prevents replacement of an existing identity', () => {
  const storage = createStorage();

  const original = saveCryptoIdentity(
    ACCOUNT_A,

    {
      ...createCryptoIdentity(ACCOUNT_A),

      keys: KEYS,
    },

    storage,
  );

  assert.throws(() =>
    saveCryptoIdentity(
      ACCOUNT_A,

      {
        ...createCryptoIdentity(ACCOUNT_A),

        keys: KEYS,
      },

      storage,
    ),
  );

  assert.deepEqual(
    readCryptoIdentity(ACCOUNT_A, storage),

    original,
  );
});

test('rejects corrupted metadata and cross-account identity substitution', () => {
  const storage = createStorage();

  storage.setItem(
    getMetadataKey(ACCOUNT_A),

    'invalid-json',
  );

  assert.throws(() => readCryptoIdentity(ACCOUNT_A, storage));

  storage.setItem(
    getMetadataKey(ACCOUNT_A),

    JSON.stringify({
      ...createCryptoIdentity(ACCOUNT_B),

      keys: KEYS,
    }),
  );

  assert.throws(() => readCryptoIdentity(ACCOUNT_A, storage));
});

/* ========================================
   PASSPHRASE VALIDATION
   ======================================== */

test('validates passphrase length without trimming or normalizing', () => {
  assert.throws(() => validateCryptoPassphrase('too-short'));

  assert.throws(() => validateCryptoPassphrase('a'.repeat(129)));

  assert.throws(() => validateCryptoPassphrase('\ud800'.repeat(15)));

  const passphrase = '  separate crypto secret  ';

  assert.equal(
    validateCryptoPassphrase(passphrase),

    passphrase,
  );
});

/* ========================================
   EXCLUSIVE OWNERSHIP
   ======================================== */

test('prevents simultaneous ownership and permits reacquisition after release', async () => {
  const locks = createMockLocks();

  const releaseFirst = await acquireCryptoOwnership(
    ACCOUNT_A,

    locks,
  );

  try {
    await assert.rejects(
      () => acquireCryptoOwnership(ACCOUNT_A, locks),

      /already unlocked/,
    );

    const releaseOtherAccount = await acquireCryptoOwnership(
      ACCOUNT_B,

      locks,
    );

    await releaseOtherAccount();
  } finally {
    await releaseFirst();
  }

  const releaseAgain = await acquireCryptoOwnership(
    ACCOUNT_A,

    locks,
  );

  await releaseAgain();

  /* Releasing twice is harmless. */

  await releaseAgain();
});

test('fails closed when Web Locks is unavailable', async () => {
  await assert.rejects(
    () =>
      acquireCryptoOwnership(
        ACCOUNT_A,

        null,
      ),

    /does not support/,
  );
});
