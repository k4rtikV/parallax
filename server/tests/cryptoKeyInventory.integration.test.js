import test from 'node:test';

import assert from 'node:assert/strict';

import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';

import mongoose from 'mongoose';

import { getCryptoDeviceModel } from '../src/models/CryptoDevice.js';

import { canonicalJson } from '../src/security/matrixKeyValidation.js';

import { registerCryptoDevice } from '../src/services/cryptoDeviceService.js';

import {
  getCryptoKeyInventory,
  claimCryptoKey,
  replenishCryptoKeys,
} from '../src/services/cryptoKeyInventory.js';

/* ========================================
   CRYPTOGRAPHIC FIXTURES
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

function createFixture({
  userId,

  includeFallback = true,
}) {
  const deviceId = randomUUID().replaceAll('-', '').toUpperCase();

  const matrixUserId = `@${userId}:parallax.invalid`;

  const signingIdentity = generateKeyPairSync('ed25519');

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

  function oneTimeKey() {
    return signed({
      key: createAgreementKey(),
    });
  }

  function fallbackKey() {
    return signed({
      key: createAgreementKey(),

      fallback: true,
    });
  }

  const payload = {
    device_keys: signed({
      user_id: matrixUserId,

      device_id: deviceId,

      algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],

      keys: {
        [`ed25519:${deviceId}`]: rawPublicKey(signingIdentity.publicKey),

        [`curve25519:${deviceId}`]: createAgreementKey(),
      },
    }),

    one_time_keys: {
      'signed_curve25519:initial1': oneTimeKey(),

      'signed_curve25519:initial2': oneTimeKey(),

      'signed_curve25519:initial3': oneTimeKey(),
    },

    fallback_keys: includeFallback
      ? {
          'signed_curve25519:fallback1': fallbackKey(),
        }
      : {},
  };

  return {
    deviceId,

    payload,

    oneTimeKey,

    fallbackKey,
  };
}

/* ========================================
   INTEGRATION TEST
   ======================================== */

test(
  'cryptographic inventory preserves initial keys and prevents concurrent reuse',

  { timeout: 120000 },

  async (t) => {
    assert.ok(process.env.MONGODB_URI);

    assert.equal(
      process.env.NODE_ENV,

      'development',
    );

    const databaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    let connected = false;

    /* ====================================
       SAFE TEST CLEANUP
       ==================================== */

    t.after(async () => {
      try {
        if (connected) {
          assert.equal(
            connection.name,

            databaseName,
          );

          assert.match(
            databaseName,

            /^parallax_test_[a-f0-9]{24}$/,
          );

          try {
            await connection.db.collection('cryptoDevices').drop();
          } catch (error) {
            if (error.code !== 26) {
              throw error;
            }
          }
        }
      } finally {
        await connection.close();
      }
    });

    /* ====================================
       ISOLATED DATABASE
       ==================================== */

    await connection.openUri(
      process.env.MONGODB_URI,

      {
        dbName: databaseName,

        maxPoolSize: 6,

        minPoolSize: 0,

        serverSelectionTimeoutMS: 10000,

        autoCreate: false,

        autoIndex: false,
      },
    );

    connected = true;

    assert.equal(
      connection.name,

      databaseName,
    );

    const CryptoDevice = getCryptoDeviceModel(connection);

    await CryptoDevice.createIndexes();

    /*
     * Synthetic account identifiers.
     *
     * This suite tests internal database
     * services, not HTTP authentication.
     */

    const userId = String(new mongoose.Types.ObjectId());

    const fixture = createFixture({
      userId,
    });

    const options = {
      userId,

      deviceId: fixture.deviceId,

      model: CryptoDevice,
    };

    /* ====================================
       INITIAL REGISTRATION
       ==================================== */

    const registered = await registerCryptoDevice({
      ...options,

      payload: fixture.payload,
    });

    assert.equal(
      registered.created,

      true,
    );

    assert.equal(
      registered.device.status,

      'pending',
    );

    assert.equal(
      registered.device.oneTimeKeyCount,

      3,
    );

    const beforeMigration = await CryptoDevice.findOne({
      userId,

      deviceId: fixture.deviceId,
    })
      .select('+oneTimeKeys +fallbackKeys +bundleDigest +inventoryRevision +keyInventory')
      .lean();

    assert.equal(
      beforeMigration.inventoryRevision,

      undefined,
    );

    assert.equal(
      beforeMigration.keyInventory,

      undefined,
    );

    /* ====================================
       CONCURRENT LAZY INITIALIZATION
       ==================================== */

    const initialized = await Promise.all(
      Array.from(
        { length: 4 },

        () => getCryptoKeyInventory(options),
      ),
    );

    for (const inventory of initialized) {
      assert.deepEqual(
        inventory,

        {
          revision: 0,

          availableOneTimeKeys: 3,

          fallbackKeyId: 'signed_curve25519:fallback1',

          fallbackUsed: false,

          totalRecordedKeys: 4,
        },
      );
    }

    /* ====================================
       CONCURRENT ONE-TIME KEY CLAIMS
       ==================================== */

    const claims = await Promise.all(
      Array.from(
        { length: 8 },

        () =>
          claimCryptoKey({
            ...options,

            allowFallback: true,
          }),
      ),
    );

    assert.ok(claims.every(Boolean));

    const oneTimeClaims = claims.filter((claim) => !claim.fallback);

    const fallbackClaims = claims.filter((claim) => claim.fallback);

    assert.equal(
      oneTimeClaims.length,

      3,
    );

    assert.equal(
      fallbackClaims.length,

      5,
    );

    assert.equal(
      new Set(oneTimeClaims.map((claim) => claim.keyId)).size,

      3,
    );

    for (const claim of oneTimeClaims) {
      assert.deepEqual(
        claim.signedKey,

        fixture.payload.one_time_keys[claim.keyId],
      );
    }

    for (const claim of fallbackClaims) {
      assert.equal(
        claim.keyId,

        'signed_curve25519:fallback1',
      );

      assert.deepEqual(
        claim.signedKey,

        fixture.payload.fallback_keys[claim.keyId],
      );
    }

    const exhausted = await getCryptoKeyInventory(options);

    assert.equal(
      exhausted.availableOneTimeKeys,

      0,
    );

    assert.equal(
      exhausted.fallbackUsed,

      true,
    );

    /* Fallback reuse requires opt-in. */

    assert.equal(
      await claimCryptoKey(options),

      null,
    );

    /* ====================================
       CONSUMED KEY REPLAY
       ==================================== */

    const replay = await replenishCryptoKeys({
      ...options,

      payload: {
        one_time_keys: fixture.payload.one_time_keys,

        fallback_keys: fixture.payload.fallback_keys,
      },
    });

    assert.deepEqual(
      replay,

      exhausted,
    );

    assert.equal(
      replay.availableOneTimeKeys,

      0,
    );

    /* ====================================
       SIGNED KEY REPLENISHMENT
       ==================================== */

    const freshUpload = {
      one_time_keys: {
        'signed_curve25519:fresh1': fixture.oneTimeKey(),

        'signed_curve25519:fresh2': fixture.oneTimeKey(),
      },
    };

    const replenished = await replenishCryptoKeys({
      ...options,

      payload: freshUpload,
    });

    assert.equal(
      replenished.availableOneTimeKeys,

      2,
    );

    assert.equal(
      replenished.totalRecordedKeys,

      6,
    );

    /* Identical upload retries are safe. */

    const repeated = await replenishCryptoKeys({
      ...options,

      payload: freshUpload,
    });

    assert.deepEqual(
      repeated,

      replenished,
    );

    /* ====================================
       REJECT KEY ID COLLISIONS
       ==================================== */

    await assert.rejects(
      () =>
        replenishCryptoKeys({
          ...options,

          payload: {
            one_time_keys: {
              'signed_curve25519:initial1': fixture.oneTimeKey(),
            },
          },
        }),

      {
        code: 'CRYPTO_KEY_CONFLICT',
      },
    );

    /* ====================================
       REJECT REUSED PUBLIC KEY MATERIAL
       ==================================== */

    await assert.rejects(
      () =>
        replenishCryptoKeys({
          ...options,

          payload: {
            one_time_keys: {
              'signed_curve25519:renamed':
                fixture.payload.one_time_keys['signed_curve25519:initial1'],
            },
          },
        }),

      {
        code: 'CRYPTO_KEY_CONFLICT',
      },
    );

    /* ====================================
       REJECT INVALID SIGNATURES
       ==================================== */

    const tampered = fixture.oneTimeKey();

    tampered.key = createAgreementKey();

    await assert.rejects(
      () =>
        replenishCryptoKeys({
          ...options,

          payload: {
            one_time_keys: {
              'signed_curve25519:tampered': tampered,
            },
          },
        }),

      {
        code: 'INVALID_CRYPTO_SIGNATURE',
      },
    );

    /* ====================================
       FALLBACK KEY ROTATION
       ==================================== */

    const fallbackUpload = {
      fallback_keys: {
        'signed_curve25519:fallback2': fixture.fallbackKey(),
      },
    };

    const rotated = await replenishCryptoKeys({
      ...options,

      payload: fallbackUpload,

      expectedFallbackId: 'signed_curve25519:fallback1',
    });

    assert.equal(
      rotated.fallbackKeyId,

      'signed_curve25519:fallback2',
    );

    assert.equal(
      rotated.fallbackUsed,

      false,
    );

    assert.equal(
      rotated.availableOneTimeKeys,

      2,
    );

    /* Old fallback retries cannot reactivate it. */

    const oldFallbackReplay = await replenishCryptoKeys({
      ...options,

      payload: {
        fallback_keys: fixture.payload.fallback_keys,
      },
    });

    assert.deepEqual(
      oldFallbackReplay,

      rotated,
    );

    /* ====================================
       REJECT STALE FALLBACK ROTATION
       ==================================== */

    await assert.rejects(
      () =>
        replenishCryptoKeys({
          ...options,

          payload: {
            fallback_keys: {
              'signed_curve25519:fallback3': fixture.fallbackKey(),
            },
          },

          expectedFallbackId: 'signed_curve25519:fallback1',
        }),

      {
        code: 'CRYPTO_FALLBACK_CHANGED',
      },
    );

    assert.deepEqual(
      await getCryptoKeyInventory(options),

      rotated,
    );

    /* ====================================
       INVENTORY CAPACITY
       ==================================== */

    const oversizedUpload = {
      one_time_keys: Object.fromEntries(
        Array.from(
          { length: 200 },

          (_, index) => [`signed_curve25519:capacity${index}`, fixture.oneTimeKey()],
        ),
      ),
    };

    await assert.rejects(
      () =>
        replenishCryptoKeys({
          ...options,

          payload: oversizedUpload,
        }),

      {
        code: 'CRYPTO_KEY_INVENTORY_FULL',
      },
    );

    assert.deepEqual(
      await getCryptoKeyInventory(options),

      rotated,
    );

    /* ====================================
       FRESH KEYS REMAIN CLAIMABLE
       ==================================== */

    const freshClaims = await Promise.all([claimCryptoKey(options), claimCryptoKey(options)]);

    assert.ok(freshClaims.every(Boolean));

    assert.equal(
      new Set(freshClaims.map((claim) => claim.keyId)).size,

      2,
    );

    assert.ok(freshClaims.every((claim) => !claim.fallback));

    assert.equal(
      await claimCryptoKey(options),

      null,
    );

    const fallbackClaim = await claimCryptoKey({
      ...options,

      allowFallback: true,
    });

    assert.equal(
      fallbackClaim.fallback,

      true,
    );

    assert.equal(
      fallbackClaim.keyId,

      'signed_curve25519:fallback2',
    );

    /* ====================================
       ORIGINAL REGISTRATION IMMUTABILITY
       ==================================== */

    const persisted = await CryptoDevice.findOne({
      userId,

      deviceId: fixture.deviceId,
    })
      .select('+oneTimeKeys +fallbackKeys +bundleDigest +inventoryRevision +keyInventory')
      .lean();

    assert.equal(
      persisted.oneTimeKeys,

      beforeMigration.oneTimeKeys,
    );

    assert.equal(
      persisted.fallbackKeys,

      beforeMigration.fallbackKeys,
    );

    assert.equal(
      persisted.bundleDigest,

      beforeMigration.bundleDigest,
    );

    assert.equal(
      persisted.oneTimeKeyCount,

      3,
    );

    assert.equal(
      persisted.status,

      'pending',
    );

    const consumed = persisted.keyInventory.entries.filter((entry) => entry.state === 'consumed');

    assert.equal(
      consumed.length,

      5,
    );

    for (const entry of consumed) {
      assert.equal(
        Object.hasOwn(
          entry,

          'signedJson',
        ),

        false,
      );
    }

    /* Original registration retries still work. */

    const registrationRetry = await registerCryptoDevice({
      ...options,

      payload: fixture.payload,
    });

    assert.equal(
      registrationRetry.created,

      false,
    );

    assert.equal(
      registrationRetry.device.oneTimeKeyCount,

      3,
    );

    /* ====================================
       DEVICE WITHOUT FALLBACK KEY
       ==================================== */

    const secondFixture = createFixture({
      userId,

      includeFallback: false,
    });

    const secondOptions = {
      userId,

      deviceId: secondFixture.deviceId,

      model: CryptoDevice,
    };

    await registerCryptoDevice({
      ...secondOptions,

      payload: secondFixture.payload,
    });

    const secondClaims = await Promise.all(
      Array.from(
        { length: 5 },

        () =>
          claimCryptoKey({
            ...secondOptions,

            allowFallback: true,
          }),
      ),
    );

    assert.equal(
      secondClaims.filter(Boolean).length,

      3,
    );

    assert.equal(
      secondClaims.filter((claim) => claim === null).length,

      2,
    );

    /* ====================================
       CROSS-ACCOUNT LOOKUP REJECTION
       ==================================== */

    await assert.rejects(
      () =>
        getCryptoKeyInventory({
          ...options,

          userId: String(new mongoose.Types.ObjectId()),
        }),

      {
        code: 'CRYPTO_DEVICE_NOT_FOUND',
      },
    );
  },
);
