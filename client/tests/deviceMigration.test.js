import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { DEVICE_MIGRATION_TTL_MS, deviceMigrationSignatureMessage } from '@parallax/shared';
import { createAccountDeviceTrust } from '../src/crypto/accountDeviceTrust.js';
import { deviceFingerprint } from '../src/crypto/peerVerification.js';

const accountId = '0123456789abcdef01234567';
const deviceId = 'B'.repeat(32);
const username = '_legacy';
const userId = '@' + accountId + ':parallax.invalid';
const legacy = {
  state: 'migration-required',
  revision: null,
  rootDeviceId: null,
  authorized: [],
  requested: [],
};
const raw = (pair) =>
  pair.publicKey
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('base64')
    .replace(/=+$/, '');

async function fixture(overrides = {}) {
  const pair = generateKeyPairSync('ed25519');
  const keys = { ed25519: raw(pair), curve25519: raw(generateKeyPairSync('x25519')) };
  const identity = { accountId, deviceId, userId, keys };
  const device = { deviceId, matrixUserId: userId, status: 'pending', keys };
  const fingerprint = await deviceFingerprint({
    accountId,
    deviceId,
    signingKey: keys.ed25519,
    agreementKey: keys.curve25519,
  });
  const issuedAt = Date.now();
  const challenge = {
    version: 1,
    database: 'parallax_dev',
    accountId,
    username,
    deviceId,
    fingerprint,
    nonce: 'N'.repeat(43),
    issuedAt,
    expiresAt: issuedAt + DEVICE_MIGRATION_TTL_MS,
  };
  const calls = [];
  const controller = new AbortController();
  const client = createAccountDeviceTrust({
    identity,
    sessionId: 'fixture-session',
    run: (work, signal) => work(signal ?? controller.signal),
    fingerprint: deviceFingerprint,
    checkIdentity: async () => {
      calls.push('identity');
    },
    readTrust: async () => legacy,
    listDevices: async () => [device],
    sign: async (message) => {
      calls.push(message);
      return sign(null, Buffer.from(message), pair.privateKey)
        .toString('base64')
        .replace(/=+$/, '');
    },
    challenge: async () => {
      throw new Error('Unexpected online challenge');
    },
    commit: async () => {
      throw new Error('Unexpected online commit');
    },
    ...overrides,
  });
  return { client, device, challenge, controller, calls, pair };
}

test('legacy browser signs canonical offline migration proof only, with local registered identity and fresh session checks', async () => {
  const f = await fixture();
  const signature = await f.client.signMigrationProof({
    challenge: f.challenge,
    username,
    confirmation: 'MIGRATE',
  });
  const message = deviceMigrationSignatureMessage(f.challenge);
  assert.ok(verify(null, Buffer.from(message), f.pair.publicKey, Buffer.from(signature, 'base64')));
  assert.equal(f.calls.filter((call) => call === message).length, 1);
  assert.equal(f.calls.filter((call) => call === 'identity').length, 4);
});

test('migration signer rejects wrong account, device, username, fingerprint, time, unexpected fields or missing explicit confirmation', async () => {
  for (const [update, confirmation] of [
    [{ accountId: '0123456789abcdef01234568' }, 'MIGRATE'],
    [{ deviceId: 'A'.repeat(32) }, 'MIGRATE'],
    [{ username: '_wrong' }, 'MIGRATE'],
    [{ fingerprint: 'F'.repeat(64) }, 'MIGRATE'],
    [{ issuedAt: 1, expiresAt: 1 + DEVICE_MIGRATION_TTL_MS }, 'MIGRATE'],
    [{ extra: true }, 'MIGRATE'],
    [{}, ''],
  ]) {
    const f = await fixture();
    await assert.rejects(
      f.client.signMigrationProof({
        challenge: { ...f.challenge, ...update },
        username,
        confirmation,
      }),
    );
    assert.ok(f.calls.every((call) => call === 'identity'));
  }
});

test('migration signer rejects retired device, initialized trust and session invalidation', async () => {
  const f = await fixture();
  f.device.status = 'retired';
  await assert.rejects(
    f.client.signMigrationProof({ challenge: f.challenge, username, confirmation: 'MIGRATE' }),
  );
  assert.ok(f.calls.every((call) => call === 'identity'));
  const initialized = await fixture({
    readTrust: async () => ({
      state: 'bootstrap-required',
      revision: 0,
      rootDeviceId: null,
      authorized: [],
      requested: [],
    }),
  });
  await assert.rejects(
    initialized.client.signMigrationProof({
      challenge: initialized.challenge,
      username,
      confirmation: 'MIGRATE',
    }),
  );
  const invalidated = await fixture({
    checkIdentity: async () => {
      throw new Error('session changed');
    },
  });
  await assert.rejects(
    invalidated.client.signMigrationProof({
      challenge: invalidated.challenge,
      username,
      confirmation: 'MIGRATE',
    }),
  );
  const aborted = await fixture();
  aborted.controller.abort();
  await assert.rejects(
    aborted.client.signMigrationProof({
      challenge: aborted.challenge,
      username,
      confirmation: 'MIGRATE',
    }),
  );
});
