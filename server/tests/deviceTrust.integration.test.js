import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import mongoose from 'mongoose';
import { deviceTrustBinding, deviceTrustSignatureMessage } from '@parallax/shared';
import { getUserModel } from '../src/models/User.js';
import { getCryptoDeviceModel } from '../src/models/CryptoDevice.js';
import { registerAccount } from '../src/services/authService.js';
import { registerCryptoDevice } from '../src/services/cryptoDeviceService.js';
import { canonicalJson } from '../src/security/matrixKeyValidation.js';
import {
  createDeviceTrustService,
  trustFingerprint,
  assertLegacyRetirementAllowed,
} from '../src/services/deviceTrustService.js';

function rawKey(pair) {
  return pair.publicKey
    .export({ type: 'spki', format: 'der' })
    .subarray(-32)
    .toString('base64')
    .replace(/=+$/, '');
}

function fixture(accountId) {
  const pair = generateKeyPairSync('ed25519');
  const deviceId = randomUUID().replaceAll('-', '').toUpperCase();
  const matrixUserId = '@' + accountId + ':parallax.invalid';
  const signingKey = rawKey(pair);
  const agreementKey = rawKey(generateKeyPairSync('x25519'));
  const signature = (message) =>
    sign(null, Buffer.from(message), pair.privateKey).toString('base64').replace(/=+$/, '');
  const signed = (value) => ({
    ...value,
    signatures: { [matrixUserId]: { ['ed25519:' + deviceId]: signature(canonicalJson(value)) } },
  });
  return {
    deviceId,
    signingKey,
    agreementKey,
    signature,
    payload: {
      device_keys: signed({
        user_id: matrixUserId,
        device_id: deviceId,
        algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],
        keys: { ['ed25519:' + deviceId]: signingKey, ['curve25519:' + deviceId]: agreementKey },
      }),
      one_time_keys: {
        'signed_curve25519:one': signed({ key: rawKey(generateKeyPairSync('x25519')) }),
      },
      fallback_keys: {
        'signed_curve25519:fallback': signed({
          key: rawKey(generateKeyPairSync('x25519')),
          fallback: true,
        }),
      },
    },
  };
}

test(
  'isolated MongoDB: explicit signup bootstrap, real registration, durable trust and competing CAS approvals',
  { timeout: 120000 },
  async (t) => {
    assert.ok(process.env.MONGODB_URI, 'MONGODB_URI is required');
    assert.equal(process.env.NODE_ENV, 'development');
    const dbName = 'parallax_test_' + randomUUID().replaceAll('-', '').slice(0, 24);
    const connection = mongoose.createConnection();
    const createdCollections = [];
    t.after(async () => {
      try {
        if (connection.readyState === 1) {
          assert.equal(connection.name, dbName);
          assert.ok(dbName.startsWith('parallax_test_'));
          for (const name of createdCollections) await connection.db.collection(name).drop();
        }
      } finally {
        await connection.close();
      }
    });
    await connection.openUri(process.env.MONGODB_URI, {
      dbName,
      maxPoolSize: 4,
      minPoolSize: 0,
      serverSelectionTimeoutMS: 10000,
      autoCreate: false,
      autoIndex: false,
    });
    const userModel = getUserModel(connection);
    const deviceModel = getCryptoDeviceModel(connection);
    for (const model of [userModel, deviceModel]) {
      await model.createCollection();
      createdCollections.push(model.collection.name);
      await model.createIndexes();
    }

    const account = await registerAccount(
      { username: '_trusttest', password: 'parallax-test-password-42' },
      userModel,
    );
    const accountId = account.id;
    const legacy = await userModel.create({
      username: '_legacytest',
      passwordHash: '$argon2id$v=19$m=65536,t=3,p=1$AAAA$BBBB',
    });
    const first = createDeviceTrustService({ userModel, deviceModel });
    const second = createDeviceTrustService({ userModel, deviceModel });
    assert.equal((await first.state({ accountId })).state, 'bootstrap-required');
    assert.equal(
      (await first.state({ accountId: String(legacy._id) })).state,
      'migration-required',
    );
    assert.equal((await userModel.findById(accountId)).deviceTrust, undefined);
    assert.equal(Object.hasOwn(account, 'deviceTrust'), false);
    await assertLegacyRetirementAllowed({ accountId: String(legacy._id), userModel });
    await assert.rejects(assertLegacyRetirementAllowed({ accountId, userModel }), {
      code: 'CRYPTO_TRUST_RETIREMENT_REQUIRED',
    });

    const root = fixture(accountId);
    const targetA = fixture(accountId);
    const targetB = fixture(accountId);
    for (const device of [root, targetA, targetB]) {
      const registration = await registerCryptoDevice({
        userId: accountId,
        deviceId: device.deviceId,
        payload: device.payload,
        model: deviceModel,
      });
      assert.equal(registration.device.status, 'pending');
    }

    async function makeProof(service, action, actor, target = actor) {
      const sessionId = 'fixture-session';
      const body = {
        action,
        deviceId: actor.deviceId,
        targetDeviceId: target.deviceId,
        fingerprint: trustFingerprint(accountId, target),
      };
      const args = { accountId, sessionId, body };
      const { nonce, revision } = await service.challenge(args);
      return {
        ...args,
        body: {
          ...body,
          nonce,
          signature: actor.signature(
            deviceTrustSignatureMessage({
              accountId,
              deviceId: actor.deviceId,
              sessionId,
              nonce,
              fallbackId: deviceTrustBinding({ ...body, revision }),
            }),
          ),
        },
      };
    }
    await assert.rejects(makeProof(first, 'bootstrap', targetA), { code: 'CRYPTO_TRUST_DENIED' });
    const roots = await Promise.all([
      makeProof(first, 'bootstrap', root),
      makeProof(second, 'bootstrap', root),
    ]);
    const boot = await Promise.allSettled([first.commit(roots[0]), second.commit(roots[1])]);
    assert.equal(boot.filter((r) => r.status === 'fulfilled').length, 1);
    await first.commit(await makeProof(first, 'request', targetA));
    await second.commit(await makeProof(second, 'request', targetB));
    const approvals = await Promise.all([
      makeProof(first, 'approve', root, targetA),
      makeProof(second, 'approve', root, targetB),
    ]);
    const outcomes = await Promise.allSettled([
      first.commit(approvals[0]),
      second.commit(approvals[1]),
    ]);
    assert.equal(outcomes.filter((r) => r.status === 'fulfilled').length, 1);
    const freshService = createDeviceTrustService({ userModel, deviceModel });
    const state = await freshService.state({ accountId });
    assert.equal(state.revision, 4);
    assert.equal(state.authorized.length, 2);
    assert.equal(state.requested.length, 1);
    const remaining = [targetA, targetB].find((device) => device.deviceId === state.requested[0]);
    await freshService.commit(await makeProof(freshService, 'approve', root, remaining));
    const final = await freshService.state({ accountId });
    assert.equal(final.revision, 5);
    assert.deepEqual(
      new Set(final.authorized),
      new Set([root.deviceId, targetA.deviceId, targetB.deviceId]),
    );
    assert.deepEqual(final.requested, []);
    const stored = await deviceModel.find({ userId: accountId }).lean();
    assert.equal(stored.length, 3);
    assert.ok(stored.every((device) => device.status === 'pending'));
    for (const device of [root, targetA, targetB]) {
      const record = stored.find((row) => row.deviceId === device.deviceId);
      assert.equal(record.signingKey, device.signingKey);
      assert.equal(record.agreementKey, device.agreementKey);
    }
  },
);
