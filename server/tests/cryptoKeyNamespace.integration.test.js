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

const SHARED_KEY_ID = 'signed_curve25519:AAAAAAAAAAA';

function base64(bytes) {
  return bytes.toString('base64').replace(/=+$/, '');
}

function rawPublicKey(publicKey) {
  return base64(
    publicKey
      .export({
        format: 'der',
        type: 'spki',
      })
      .subarray(-32),
  );
}

function createAgreementKey() {
  return rawPublicKey(generateKeyPairSync('x25519').publicKey);
}

function createFixture(userId, includeFallback) {
  const deviceId = randomUUID().replaceAll('-', '').toUpperCase();

  const matrixUserId = `@${userId}:parallax.invalid`;

  const signingIdentity = generateKeyPairSync('ed25519');

  function signed(object) {
    return {
      ...object,

      signatures: {
        [matrixUserId]: {
          [`ed25519:${deviceId}`]: base64(
            sign(null, Buffer.from(canonicalJson(object)), signingIdentity.privateKey),
          ),
        },
      },
    };
  }

  const oneTimeKey = signed({
    key: createAgreementKey(),
  });

  const fallbackKey = signed({
    key: createAgreementKey(),
    fallback: true,
  });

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
      [SHARED_KEY_ID]: oneTimeKey,
    },

    fallback_keys: includeFallback
      ? {
          [SHARED_KEY_ID]: fallbackKey,
        }
      : {},
  };

  return {
    deviceId,
    payload,
    oneTimeKey,
    fallbackKey,
    signed,
  };
}

test(
  'one-time and fallback key namespaces remain independent without weakening replay protection',

  { timeout: 120000 },

  async (t) => {
    assert.ok(process.env.MONGODB_URI);

    assert.equal(process.env.NODE_ENV, 'development');

    const databaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    let connected = false;

    t.after(async () => {
      try {
        if (connected) {
          assert.equal(connection.name, databaseName);

          assert.match(databaseName, /^parallax_test_[a-f0-9]{24}$/);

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

    const CryptoDevice = getCryptoDeviceModel(connection);

    await CryptoDevice.createIndexes();

    const userId = String(new mongoose.Types.ObjectId());

    /*
     * Test both initial registration with
     * overlapping IDs and subsequent
     * fallback publication.
     */

    for (const includeFallback of [true, false]) {
      const fixture = createFixture(userId, includeFallback);

      const options = {
        userId,
        deviceId: fixture.deviceId,
        model: CryptoDevice,
      };

      await registerCryptoDevice({
        ...options,
        payload: fixture.payload,
      });

      const initial = await getCryptoKeyInventory(options);

      assert.equal(initial.availableOneTimeKeys, 1);

      if (!includeFallback) {
        assert.equal(initial.fallbackKeyId, null);

        await replenishCryptoKeys({
          ...options,

          expectedFallbackId: null,

          payload: {
            fallback_keys: {
              [SHARED_KEY_ID]: fixture.fallbackKey,
            },

            one_time_keys: {},
          },
        });
      }

      const synchronized = await getCryptoKeyInventory(options);

      assert.equal(synchronized.availableOneTimeKeys, 1);

      assert.equal(synchronized.fallbackKeyId, SHARED_KEY_ID);

      assert.equal(synchronized.totalRecordedKeys, 2);

      /*
       * Same identifier, different key type
       * and distinct public key material.
       */

      const oneTimeClaim = await claimCryptoKey(options);

      assert.equal(oneTimeClaim.keyId, SHARED_KEY_ID);

      assert.equal(oneTimeClaim.fallback, false);

      assert.deepEqual(oneTimeClaim.signedKey, fixture.oneTimeKey);

      const fallbackClaim = await claimCryptoKey({
        ...options,
        allowFallback: true,
      });

      assert.equal(fallbackClaim.keyId, SHARED_KEY_ID);

      assert.equal(fallbackClaim.fallback, true);

      assert.deepEqual(fallbackClaim.signedKey, fixture.fallbackKey);

      assert.notEqual(oneTimeClaim.signedKey.key, fallbackClaim.signedKey.key);

      /*
       * Identical upload retries cannot
       * reactivate consumed one-time keys.
       */

      const replay = await replenishCryptoKeys({
        ...options,

        payload: {
          one_time_keys: {
            [SHARED_KEY_ID]: fixture.oneTimeKey,
          },

          fallback_keys: {
            [SHARED_KEY_ID]: fixture.fallbackKey,
          },
        },
      });

      assert.equal(replay.availableOneTimeKeys, 0);

      assert.equal(replay.fallbackUsed, true);

      assert.equal(replay.totalRecordedKeys, 2);

      /*
       * Different material under the same
       * ID within one namespace is rejected.
       */

      await assert.rejects(
        () =>
          replenishCryptoKeys({
            ...options,

            payload: {
              one_time_keys: {
                [SHARED_KEY_ID]: fixture.signed({
                  key: createAgreementKey(),
                }),
              },
            },
          }),

        {
          code: 'CRYPTO_KEY_CONFLICT',
        },
      );

      await assert.rejects(
        () =>
          replenishCryptoKeys({
            ...options,

            expectedFallbackId: SHARED_KEY_ID,

            payload: {
              fallback_keys: {
                [SHARED_KEY_ID]: fixture.signed({
                  key: createAgreementKey(),
                  fallback: true,
                }),
              },
            },
          }),

        {
          code: 'CRYPTO_KEY_CONFLICT',
        },
      );

      /*
       * Public key material cannot be reused
       * across the two namespaces.
       */

      await assert.rejects(
        () =>
          replenishCryptoKeys({
            ...options,

            expectedFallbackId: SHARED_KEY_ID,

            payload: {
              fallback_keys: {
                'signed_curve25519:reused': fixture.signed({
                  key: fixture.oneTimeKey.key,
                  fallback: true,
                }),
              },
            },
          }),

        {
          code: 'CRYPTO_KEY_CONFLICT',
        },
      );

      assert.deepEqual(await getCryptoKeyInventory(options), replay);

      assert.equal(await claimCryptoKey(options), null);
    }
  },
);
