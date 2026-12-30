import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync, sign } from 'node:crypto';
import { deviceMigrationSignatureMessage, deviceTrustSignatureMessage } from '@parallax/shared';
import { createOfflineDeviceMigration } from '../src/services/deviceMigrationService.js';
import { trustFingerprint } from '../src/services/deviceTrustService.js';
import { initialDeviceTrust } from '../src/security/deviceTrustPolicy.js';

const accountId = '0123456789abcdef01234567';
const database = 'parallax_dev';
const username = '_legacy';
const confirmation = 'MIGRATE ' + database + '/' + username;
const raw = (pair) =>
  pair.publicKey
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('base64')
    .replace(/=+$/, '');
function fixture() {
  let clock = Date.now();
  const user = { _id: accountId, username, status: 'active' };
  const keys = generateKeyPairSync('ed25519');
  const device = {
    userId: accountId,
    deviceId: 'B'.repeat(32),
    slot: 2,
    matrixUserId: '@' + accountId + ':parallax.invalid',
    signingKey: raw(keys),
    agreementKey: raw(generateKeyPairSync('x25519')),
    status: 'pending',
  };
  const foreign = { ...device, deviceId: 'C'.repeat(32), userId: '0123456789abcdef01234568' };
  const retired = { ...device, deviceId: 'A'.repeat(32), status: 'retired', slot: 0 };
  const devices = [retired, device, foreign];
  const query = (value) => ({
    select() {
      return this;
    },
    session() {
      return this;
    },
    async lean() {
      return structuredClone(value);
    },
  });
  let writes = 0;
  const userModel = {
    findOne(filter) {
      return query(
        user.username === filter.username && user.status === filter.status ? user : null,
      );
    },
    async updateOne(filter, update, options) {
      assert.ok(options.session);
      assert.deepEqual(filter.deviceTrust, { $exists: false });
      if (
        filter._id !== user._id ||
        filter.username !== user.username ||
        filter.status !== user.status ||
        Object.hasOwn(user, 'deviceTrust')
      )
        return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
      user.deviceTrust = structuredClone(update.$set.deviceTrust);
      writes++;
      return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    },
  };
  const deviceModel = {
    findOne(filter) {
      return query(
        devices.find((entry) => Object.entries(filter).every(([k, v]) => entry[k] === v)),
      );
    },
  };
  const service = (overrides = {}) =>
    createOfflineDeviceMigration({
      userModel,
      deviceModel,
      database,
      now: () => clock,
      runTransaction: async (work) => work({}),
      ...overrides,
    });
  const argumentsFor = (target = device) => ({
    username,
    deviceId: target.deviceId,
    fingerprint: trustFingerprint(accountId, target),
  });
  const signature = (challenge) =>
    sign(null, Buffer.from(deviceMigrationSignatureMessage(challenge)), keys.privateKey)
      .toString('base64')
      .replace(/=+$/, '');
  return {
    user,
    device,
    devices,
    foreign,
    retired,
    service,
    argumentsFor,
    signature,
    writes: () => writes,
    advance: () => {
      clock += 600000;
    },
  };
}

test('explicit migration authorizes exactly the independently chosen nonzero-slot active device; no registry mutation or replay', async () => {
  const f = fixture();
  const before = structuredClone(f.devices);
  const s = f.service();
  const challenge = await s.prepare(f.argumentsFor());
  assert.equal(f.writes(), 0);
  assert.deepEqual(await s.apply({ signature: f.signature(challenge), confirmation }), {
    state: 'initialized',
    revision: 1,
    rootDeviceId: f.device.deviceId,
    authorized: [f.device.deviceId],
    requested: [],
  });
  assert.deepEqual(f.devices, before);
  assert.equal(f.writes(), 1);
  await assert.rejects(s.apply({ signature: f.signature(challenge), confirmation }));
  await assert.rejects(f.service().prepare(f.argumentsFor()));
});

test('legacy migration rejects existing/corrupt ledger, disabled accounts, wrong fingerprint, retired and foreign identities', async () => {
  for (const trust of [initialDeviceTrust(), null, { revision: 22 }]) {
    const f = fixture();
    f.user.deviceTrust = trust;
    await assert.rejects(f.service().prepare(f.argumentsFor()));
    assert.equal(f.writes(), 0);
  }
  const f = fixture();
  await assert.rejects(f.service().prepare(f.argumentsFor(f.retired)));
  await assert.rejects(f.service().prepare(f.argumentsFor(f.foreign)));
  await assert.rejects(f.service().prepare({ ...f.argumentsFor(), fingerprint: '0'.repeat(64) }), {
    code: 'CRYPTO_TRUST_FINGERPRINT_MISMATCH',
  });
  f.user.status = 'disabled';
  await assert.rejects(f.service().prepare(f.argumentsFor()));
  assert.equal(f.writes(), 0);
});

test('challenge is one-use and bound to the exact original nonce, database, identity, scope, fingerprint and expiration', async () => {
  for (const mutate of [
    (c) => ({ ...c, database: 'other_dev' }),
    (c) => ({ ...c, nonce: 'A'.repeat(43) }),
    (c) => ({ ...c, deviceId: 'A'.repeat(32) }),
    (c) => ({ ...c, fingerprint: 'F'.repeat(64) }),
    (c) => ({ ...c, username: '_other' }),
    (c) => ({ ...c, accountId: '0123456789abcdef01234568' }),
    (c) => ({ ...c, expiresAt: c.expiresAt + 1 }),
  ]) {
    const f = fixture();
    const s = f.service();
    const c = await s.prepare(f.argumentsFor());
    await assert.rejects(s.apply({ signature: f.signature(mutate(c)), confirmation }), {
      code: 'CRYPTO_PROOF_INVALID',
    });
    await assert.rejects(s.apply({ signature: f.signature(c), confirmation }));
    assert.equal(f.writes(), 0);
  }
  const f = fixture();
  const s = f.service();
  const c = await s.prepare(f.argumentsFor());
  f.advance();
  await assert.rejects(s.apply({ signature: f.signature(c), confirmation }));
  assert.equal(f.writes(), 0);
  assert.notEqual(deviceMigrationSignatureMessage(c), deviceTrustSignatureMessage(c));
});

test('migration rechecks target keys, retirement and ledger state at commit; no automatic replacement', async () => {
  for (const change of [
    (f) => {
      f.device.status = 'retired';
    },
    (f) => {
      f.device.agreementKey = raw(generateKeyPairSync('x25519'));
    },
    (f) => {
      f.user.deviceTrust = initialDeviceTrust();
    },
    (f) => {
      f.user.status = 'disabled';
    },
  ]) {
    const f = fixture();
    const s = f.service({
      runTransaction: async (work) => {
        change(f);
        return work({});
      },
    });
    const c = await s.prepare(f.argumentsFor());
    await assert.rejects(s.apply({ signature: f.signature(c), confirmation }));
    assert.equal(f.writes(), 0);
  }
});
test('concurrent prepared migrations compete on missing-ledger CAS; operator confirmation is required', async () => {
  const f = fixture();
  const first = f.service();
  const second = f.service();
  const a = await first.prepare(f.argumentsFor());
  const b = await second.prepare(f.argumentsFor());
  await assert.rejects(first.apply({ signature: f.signature(a), confirmation: 'MIGRATE' }));
  const outcomes = await Promise.allSettled([
    first.apply({ signature: f.signature(a), confirmation }),
    second.apply({ signature: f.signature(b), confirmation }),
  ]);
  assert.equal(outcomes.filter((result) => result.status === 'fulfilled').length, 1);
  assert.equal(f.writes(), 1);
});
