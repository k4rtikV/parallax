import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import express from 'express';
import { deviceTrustBinding, deviceTrustSignatureMessage } from '@parallax/shared';
import {
  createDeviceTrustService,
  trustFingerprint,
  assertLegacyRetirementAllowed,
} from '../src/services/deviceTrustService.js';
import { initialDeviceTrust, validDeviceTrust } from '../src/security/deviceTrustPolicy.js';
import { createDeviceTrustRouter } from '../src/routes/deviceTrustRoutes.js';
import { ApiError, apiErrorHandler } from '../src/errors/ApiError.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';
import User, { toPublicUser } from '../src/models/User.js';
import { deviceFingerprint } from '../../client/src/crypto/peerVerification.js';

const accountId = '0123456789abcdef01234567';
const otherId = '0123456789abcdef01234568';
const sessionId = 'session-1';
const a = 'A'.repeat(32);
const b = 'B'.repeat(32);
const c = 'C'.repeat(32);
const d = 'D'.repeat(32);
const e = 'E'.repeat(32);
const otherDevice = 'F'.repeat(32);

function createDevice(userId, deviceId, slot) {
  const pair = generateKeyPairSync('ed25519');
  return {
    record: {
      userId,
      deviceId,
      slot,
      status: 'pending',
      signingKey: pair.publicKey
        .export({ format: 'der', type: 'spki' })
        .subarray(-32)
        .toString('base64url')
        .replace(/-/g, '+')
        .replace(/_/g, '/'),
      agreementKey: generateKeyPairSync('x25519')
        .publicKey.export({ format: 'der', type: 'spki' })
        .subarray(-32)
        .toString('base64')
        .replace(/=+$/, ''),
    },
    signature: (message) =>
      sign(null, Buffer.from(message), pair.privateKey).toString('base64').replace(/=+$/, ''),
  };
}

function query(value) {
  return {
    select() {
      return this;
    },
    lean: async () => structuredClone(value),
  };
}

function fixtures({ legacy = false, limit } = {}) {
  const users = new Map([
    [accountId, { status: 'active', ...(legacy ? {} : { deviceTrust: initialDeviceTrust() }) }],
    [otherId, { status: 'active', deviceTrust: initialDeviceTrust() }],
  ]);
  const devices = new Map(
    [a, b, c, d, e].map((id, slot) => [id, createDevice(accountId, id, slot)]),
  );
  devices.set(otherDevice, createDevice(otherId, otherDevice, 0));
  let writes = 0;
  let now = 1000;
  const userModel = {
    findOne({ _id, status }) {
      const user = users.get(_id);
      return query(user?.status === status ? user : null);
    },
    async updateOne(filter, update) {
      const user = users.get(filter._id);
      if (
        !user ||
        user.status !== filter.status ||
        user.deviceTrust?.version !== filter['deviceTrust.version'] ||
        user.deviceTrust?.revision !== filter['deviceTrust.revision']
      ) {
        return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
      }
      user.deviceTrust = structuredClone(update.$set.deviceTrust);
      writes++;
      return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    },
  };
  const deviceModel = {
    findOne(filter) {
      const record = devices.get(filter.deviceId)?.record;
      return query(
        record && Object.entries(filter).every(([key, value]) => record[key] === value)
          ? record
          : null,
      );
    },
  };
  const service = createDeviceTrustService({ userModel, deviceModel, now: () => now, limit });
  function args(action, deviceId = a, targetDeviceId = deviceId, owner = accountId) {
    return {
      accountId: owner,
      sessionId,
      body: {
        action,
        deviceId,
        targetDeviceId,
        fingerprint: trustFingerprint(owner, devices.get(targetDeviceId).record),
      },
    };
  }
  function commitArgs(args, challenge, signer = args.body.deviceId) {
    const fallbackId = deviceTrustBinding({ ...args.body, revision: challenge.revision });
    const signature = devices.get(signer).signature(
      deviceTrustSignatureMessage({
        accountId: args.accountId,
        deviceId: args.body.deviceId,
        sessionId: args.sessionId,
        nonce: challenge.nonce,
        fallbackId,
      }),
    );
    return { ...args, body: { ...args.body, nonce: challenge.nonce, signature } };
  }
  async function proof(args) {
    return commitArgs(args, await service.challenge(args));
  }
  async function apply(args) {
    return service.commit(await proof(args));
  }
  return {
    users,
    devices,
    userModel,
    deviceModel,
    service,
    args,
    commitArgs,
    proof,
    apply,
    writes: () => writes,
    advance: () => {
      now += 120000;
    },
  };
}

test('schema does not grant legacy users a trust ledger or serialize private trust metadata', async () => {
  const data = { username: '_sample', passwordHash: '$argon2id$v=19$m=65536,t=3,p=1$AAAA$BBBB' };
  const legacy = new User(data);
  await legacy.validate();
  assert.equal(legacy.deviceTrust, undefined);
  const user = new User({ ...data, deviceTrust: initialDeviceTrust() });
  await user.validate();
  assert.equal(user.deviceTrust.revision, 0);
  assert.equal(Object.hasOwn(user.toJSON(), 'deviceTrust'), false);
  assert.equal(Object.hasOwn(user.toObject(), 'deviceTrust'), false);
  assert.equal(Object.hasOwn(toPublicUser(user), 'deviceTrust'), false);
  const invalid = new User({ ...data, deviceTrust: { ...initialDeviceTrust(), revision: 5 } });
  await assert.rejects(invalid.validate(), { name: 'ValidationError' });
  assert.equal(
    validDeviceTrust({ version: 1, revision: 1, rootDeviceId: a, authorized: [a], requested: [a] }),
    false,
  );
  const filter = {
    _id: accountId,
    status: 'active',
    'deviceTrust.version': 1,
    'deviceTrust.revision': 0,
  };
  assert.equal(
    User.updateOne(filter, { $set: { deviceTrust: initialDeviceTrust() } }).cast(User)[
      'deviceTrust.revision'
    ],
    0,
  );
});

test('authorization fingerprints exactly match existing browser device fingerprints', async () => {
  const f = fixtures();
  const device = f.devices.get(a).record;
  assert.equal(
    trustFingerprint(accountId, device),
    await deviceFingerprint({ accountId, ...device }),
  );
  assert.notEqual(trustFingerprint(otherId, device), trustFingerprint(accountId, device));
});

test('legacy accounts require explicit migration and existing retirement remains available', async () => {
  const f = fixtures({ legacy: true });
  assert.equal((await f.service.state({ accountId })).state, 'migration-required');
  await assert.rejects(f.service.challenge(f.args('bootstrap')), {
    code: 'CRYPTO_TRUST_MIGRATION_REQUIRED',
  });
  await assertLegacyRetirementAllowed({ accountId, userModel: f.userModel });
  assert.equal(f.writes(), 0);
  assert.equal(f.users.get(accountId).deviceTrust, undefined);
});

test('first bootstrap requires slot zero, real possession proof, and cannot be repeated', async () => {
  const f = fixtures();
  assert.equal((await f.service.state({ accountId })).state, 'bootstrap-required');
  await assert.rejects(f.service.challenge(f.args('bootstrap', b)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  await assert.rejects(f.service.challenge(f.args('request', b)), { code: 'CRYPTO_TRUST_DENIED' });
  const args = f.args('bootstrap');
  const challenge = await f.service.challenge(args);
  await assert.rejects(f.service.commit(f.commitArgs(args, challenge, b)), {
    code: 'CRYPTO_PROOF_INVALID',
  });
  assert.equal(f.writes(), 0);
  const signed = f.commitArgs(args, challenge);
  const result = await f.service.commit(signed);
  assert.deepEqual(result, {
    state: 'initialized',
    revision: 1,
    rootDeviceId: a,
    authorized: [a],
    requested: [],
  });
  await assert.rejects(f.service.commit(signed), { code: 'CRYPTO_TRUST_DENIED' });
  await assert.rejects(f.service.challenge(f.args('bootstrap', b)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  assert.equal(f.writes(), 1);
  await assert.rejects(assertLegacyRetirementAllowed({ accountId, userModel: f.userModel }), {
    code: 'CRYPTO_TRUST_RETIREMENT_REQUIRED',
  });
});

test('new device must request using its own key and an already-authorized device must approve its exact fingerprint', async () => {
  const f = fixtures();
  await f.apply(f.args('bootstrap'));
  await assert.rejects(f.service.challenge(f.args('approve', a, b)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  const request = f.args('request', b);
  const challenge = await f.service.challenge(request);
  await assert.rejects(f.service.commit(f.commitArgs(request, challenge, a)), {
    code: 'CRYPTO_PROOF_INVALID',
  });
  assert.deepEqual((await f.service.commit(f.commitArgs(request, challenge))).requested, [b]);
  await assert.rejects(f.service.challenge(f.args('approve', b, b)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  await assert.rejects(f.service.challenge(f.args('approve', c, b)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  await assert.rejects(f.service.challenge(f.args('approve', a, otherDevice)), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  const approve = f.args('approve', a, b);
  await assert.rejects(
    f.service.challenge({ ...approve, body: { ...approve.body, fingerprint: '0'.repeat(64) } }),
    { code: 'CRYPTO_TRUST_FINGERPRINT_MISMATCH' },
  );
  const state = await f.apply(approve);
  assert.deepEqual(state.authorized, [a, b]);
  assert.deepEqual(state.requested, []);
  assert.equal(state.revision, 3);
  await f.apply(f.args('request', c));
  assert.deepEqual((await f.apply(f.args('approve', b, c))).authorized, [a, b, c]);
  assert.deepEqual((await f.service.state({ accountId: otherId })).authorized, []);
});

test('challenge is account, session, action, target, fingerprint and revision bound', async () => {
  const f = fixtures();
  await f.apply(f.args('bootstrap'));
  await f.apply(f.args('request', b));
  await f.apply(f.args('request', c));
  const args = f.args('approve', a, b);
  const signed = await f.proof(args);
  await assert.rejects(f.service.commit({ ...signed, sessionId: 'other-session' }), {
    code: 'CRYPTO_PROOF_INVALID',
  });
  await assert.rejects(f.service.commit({ ...signed, accountId: otherId }), {
    code: 'CRYPTO_TRUST_DENIED',
  });
  // Switching to another eligible target must not authorize either one.
  await assert.rejects(
    f.service.commit({ ...signed, body: { ...signed.body, ...f.args('approve', a, c).body } }),
    { code: 'CRYPTO_TRUST_CHANGED' },
  );
  assert.deepEqual((await f.service.state({ accountId })).authorized, [a]);
  const stale = await f.proof(args);
  await f.apply(f.args('request', d));
  await assert.rejects(f.service.commit(stale), { code: 'CRYPTO_TRUST_CHANGED' });
  assert.deepEqual((await f.service.state({ accountId })).authorized, [a]);
});

test('challenge expiry, capacity, wrong nonce and retired device fail closed', async () => {
  const f = fixtures({ limit: 1 });
  const args = f.args('bootstrap');
  const signed = await f.proof(args);
  await assert.rejects(f.service.challenge(args), { code: 'CRYPTO_CHALLENGE_BUSY' });
  f.advance();
  await assert.rejects(f.service.commit(signed), { code: 'CRYPTO_CHALLENGE_INVALID' });
  const fresh = await f.proof(args);
  await assert.rejects(
    f.service.commit({ ...fresh, body: { ...fresh.body, nonce: 'x'.repeat(43) } }),
    { code: 'CRYPTO_CHALLENGE_INVALID' },
  );
  f.devices.get(a).record.status = 'retired';
  await assert.rejects(f.service.commit(fresh), { code: 'CRYPTO_TRUST_DENIED' });
  assert.equal(f.writes(), 0);
});

test('simultaneous bootstrap and competing approvals persist only one revision each', async () => {
  const f = fixtures();
  const args = f.args('bootstrap');
  const results = await Promise.allSettled(
    [await f.proof(args), await f.proof(args)].map(f.service.commit),
  );
  assert.equal(results.filter((x) => x.status === 'fulfilled').length, 1);
  assert.equal(f.writes(), 1);
  await f.apply(f.args('request', b));
  await f.apply(f.args('request', c));
  const first = await f.proof(f.args('approve', a, b));
  const second = await f.proof(f.args('approve', a, c));
  const approvals = await Promise.allSettled([first, second].map(f.service.commit));
  assert.equal(approvals.filter((x) => x.status === 'fulfilled').length, 1);
  const state = await f.service.state({ accountId });
  assert.equal(state.authorized.length, 2);
  assert.equal(state.requested.length, 1);
  const remaining = state.requested[0];
  await f.apply(f.args('approve', a, remaining));
  assert.deepEqual(new Set((await f.service.state({ accountId })).authorized), new Set([a, b, c]));
});

test('corrupt or disabled account fails closed for state, retirement and issuance', async () => {
  const f = fixtures();
  f.users.get(accountId).deviceTrust = null;
  await assert.rejects(f.service.state({ accountId }), { code: 'CRYPTO_TRUST_INVALID' });
  await assert.rejects(assertLegacyRetirementAllowed({ accountId, userModel: f.userModel }), {
    code: 'CRYPTO_TRUST_INVALID',
  });
  f.users.get(accountId).status = 'disabled';
  await assert.rejects(f.service.challenge(f.args('bootstrap')), {
    code: 'AUTHENTICATION_REQUIRED',
  });
  assert.equal(f.writes(), 0);
});

test('device trust HTTP routes reject anonymous, wrong origin, mismatched session and extra fields', async (t) => {
  const f = fixtures();
  const app = express();
  app.use(
    '/api/crypto',
    createDeviceTrustRouter({
      userModel: f.userModel,
      deviceModel: f.deviceModel,
      requireAuth(req, _res, next) {
        if (req.get('Authorization') !== 'test-fixture')
          return next(new ApiError(401, 'AUTHENTICATION_REQUIRED', 'Please sign in.'));
        req.auth = { userId: accountId, sessionId };
        return next();
      },
    }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port + '/api/crypto/device-trust';
  async function request(path, body, headers = {}) {
    const response = await fetch(base + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        Origin: DEVELOPMENT_ORIGIN,
        Authorization: 'test-fixture',
        'Content-Type': 'application/json',
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, data: await response.json() };
  }
  assert.equal((await request('', undefined, { Authorization: '' })).status, 401);
  assert.equal((await request('', undefined, { Origin: 'https://example.invalid' })).status, 403);
  assert.equal((await request('')).data.state, 'bootstrap-required');
  const args = f.args('bootstrap');
  const body = { ...args.body, sessionId };
  assert.equal(
    (await request('/challenge', body, { Origin: 'https://example.invalid' })).status,
    403,
  );
  assert.equal((await request('/challenge', { ...body, sessionId: 'stale' })).status, 409);
  assert.equal((await request('/challenge', { ...body, accountId: otherId })).status, 400);
  assert.equal((await request('/challenge', body, { Authorization: '' })).status, 401);
  assert.equal((await request('/challenge', body, { 'Content-Type': 'text/plain' })).status, 415);
  const challenge = await request('/challenge', body);
  assert.equal(challenge.status, 200);
  const signed = f.commitArgs(args, challenge.data);
  const commit = await request('/commit', { ...signed.body, sessionId });
  assert.equal(commit.status, 200);
  assert.deepEqual(commit.data.authorized, [a]);
  assert.equal((await request('/commit', { ...signed.body, sessionId })).status, 403);
});
