import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import {
  createAccountDeviceTrust,
  readAccountDeviceTrust,
  matchingLocalDevice,
  matchingRegisteredDevice,
  deviceAuthorizationStatus,
} from '../src/crypto/accountDeviceTrust.js';
import {
  getDeviceTrust,
  requestDeviceTrustChallenge,
  commitDeviceTrust,
  validateDeviceTrust,
} from '../src/api/cryptoApi.js';
import { deviceFingerprint, createPeerVerification } from '../src/crypto/peerVerification.js';
import { deviceTrustBinding, deviceTrustSignatureMessage } from '@parallax/shared';

const accountId = '0123456789abcdef01234567';
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const a = 'A'.repeat(32);
const b = 'B'.repeat(32);
const nonce = 'N'.repeat(42) + 'A';
const uid = '@' + accountId + ':parallax.invalid';
const empty = {
  state: 'bootstrap-required',
  revision: 0,
  rootDeviceId: null,
  authorized: [],
  requested: [],
};
const legacy = { ...empty, state: 'migration-required', revision: null };
const initialized = {
  state: 'initialized',
  revision: 1,
  rootDeviceId: a,
  authorized: [a],
  requested: [],
};
const pending = { ...initialized, revision: 2, requested: [b] };
const approved = { ...initialized, revision: 3, authorized: [a, b] };

function setupDevice(deviceId) {
  const pair = generateKeyPairSync('ed25519');
  const raw = (key) =>
    key.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64').replace(/=+$/, '');
  const keys = {
    ed25519: raw(pair.publicKey),
    curve25519: raw(generateKeyPairSync('x25519').publicKey),
  };
  const identity = { accountId, deviceId, userId: uid, keys };
  return {
    identity,
    record: {
      deviceId,
      matrixUserId: uid,
      keys,
      status: 'pending',
      oneTimeKeyCount: 1,
      createdAt: '2026-12-27T12:00:00.000Z',
    },
    sign: (message) =>
      sign(null, Buffer.from(message), pair.privateKey).toString('base64').replace(/=+$/, ''),
    verify: (message, signature) =>
      verify(null, Buffer.from(message), pair.publicKey, Buffer.from(signature, 'base64')),
  };
}
const first = setupDevice(a);
const second = setupDevice(b);
const devices = [first.record, second.record];

async function fp(device) {
  return deviceFingerprint({
    accountId,
    deviceId: device.deviceId,
    signingKey: device.keys.ed25519,
    agreementKey: device.keys.curve25519,
  });
}
function fixture(trust = pending, actor = first, result = approved, overrides = {}) {
  const calls = [];
  const controller = new AbortController();
  const common = {
    identity: actor.identity,
    sessionId,
    run: (op, signal) => op(signal ?? controller.signal),
    sign: async (message) => {
      calls.push(['sign', message]);
      return actor.sign(message);
    },
    fingerprint: deviceFingerprint,
    checkIdentity: async (auth) => {
      assert.deepEqual(auth, { user: { id: accountId }, session: { id: sessionId } });
      calls.push(['identity']);
    },
    readTrust: async () => structuredClone(trust),
    listDevices: async () => structuredClone(devices),
    challenge: async (fields) => {
      calls.push(['challenge', fields]);
      return { nonce, revision: trust.revision };
    },
    commit: async (fields, proof) => {
      calls.push(['commit', fields, proof]);
      const message = deviceTrustSignatureMessage({
        accountId,
        deviceId: actor.identity.deviceId,
        sessionId,
        nonce,
        fallbackId: deviceTrustBinding({ ...fields, revision: trust.revision }),
      });
      assert.ok(actor.verify(message, proof.signature));
      assert.deepEqual(Object.keys(fields).sort(), [
        'action',
        'deviceId',
        'fingerprint',
        'sessionId',
        'targetDeviceId',
      ]);
      return structuredClone(result);
    },
    ...overrides,
  };
  return { client: createAccountDeviceTrust(common), calls, controller };
}
const mutations = (f) =>
  f.calls.filter(([action]) => ['challenge', 'sign', 'commit'].includes(action));

test('trust state rejects missing fields, overlapping IDs, invalid roots, impossible revisions and extra metadata', () => {
  for (const invalid of [
    null,
    {},
    { ...empty, revision: 1 },
    { ...legacy, authorized: [a] },
    { ...pending, requested: [a] },
    { ...initialized, rootDeviceId: b },
    { ...initialized, authorized: [a, a] },
    { ...pending, revision: Number.MAX_SAFE_INTEGER + 1 },
    { ...approved, extra: true },
  ])
    assert.throws(() => validateDeviceTrust(invalid), { code: 'INVALID_CRYPTO_RESPONSE' });
  for (const valid of [empty, legacy, initialized, pending, approved])
    assert.deepEqual(validateDeviceTrust(valid), valid);
});

test('bootstrap signs exact shared domain and only its own registered device', async () => {
  const f = fixture(empty, first, initialized);
  assert.deepEqual(await f.client.authorize({ action: 'bootstrap' }), initialized);
  const [[, fields], [, message], [, committed]] = mutations(f);
  assert.deepEqual(fields, {
    sessionId,
    action: 'bootstrap',
    deviceId: a,
    targetDeviceId: a,
    fingerprint: await fp(first.record),
  });
  assert.deepEqual(committed, fields);
  assert.deepEqual(JSON.parse(message), [
    'parallax:account-device-trust:v1',
    accountId,
    a,
    sessionId,
    nonce,
    JSON.stringify(['bootstrap', 0, a, fields.fingerprint]),
  ]);
});

test('new device signs its own request without changing the root', async () => {
  const f = fixture(initialized, second, pending);
  assert.deepEqual(await f.client.authorize({ action: 'request' }), pending);
  assert.equal(mutations(f)[0][1].deviceId, b);
  assert.equal(mutations(f)[0][1].targetDeviceId, b);
});

test('authorized actor approves exact independently entered target fingerprint and revision', async () => {
  const f = fixture();
  const fingerprint = await fp(second.record);
  const confirmation = fingerprint.toLowerCase().match(/.{8}/g).join(' ');
  assert.deepEqual(
    await f.client.authorize({ action: 'approve', targetDeviceId: b, confirmation }),
    approved,
  );
  assert.equal(mutations(f)[0][1].fingerprint, fingerprint);
  assert.equal(mutations(f)[0][1].deviceId, a);
  assert.equal(mutations(f)[0][1].targetDeviceId, b);
});

test('wrong or missing confirmation never requests proof or signs', async () => {
  const f = fixture();
  for (const confirmation of ['', undefined, 'F'.repeat(64), await fp(first.record)])
    await assert.rejects(
      f.client.authorize({ action: 'approve', targetDeviceId: b, confirmation }),
      /Fingerprint mismatch/,
    );
  assert.deepEqual(mutations(f), []);
});

test('legacy accounts, repeats, wrong target and unrequested/unauthorized approval fail before signing', async () => {
  for (const [trust, actor, action, targetDeviceId] of [
    [legacy, first, 'bootstrap', a],
    [initialized, first, 'bootstrap', a],
    [initialized, first, 'request', a],
    [initialized, second, 'request', a],
    [pending, second, 'request', b],
    [initialized, first, 'approve', b],
    [pending, second, 'approve', a],
    [pending, first, 'approve', a],
  ]) {
    const f = fixture(trust, actor);
    await assert.rejects(f.client.authorize({ action, targetDeviceId }));
    assert.deepEqual(mutations(f), []);
  }
});

test('changed local keys and inconsistent or cross-account registry fail closed', async () => {
  const cases = [
    [{ ...first.record, keys: second.record.keys }, second.record],
    [first.record, { ...second.record, status: 'retired' }],
    [
      first.record,
      { ...second.record, matrixUserId: '@123456789012345678901234:parallax.invalid' },
    ],
  ];
  for (const list of cases) {
    const f = fixture(pending, first, approved, { listDevices: async () => list });
    await assert.rejects(
      f.client.authorize({
        action: 'approve',
        targetDeviceId: b,
        confirmation: await fp(second.record),
      }),
      /do not match/,
    );
    assert.deepEqual(mutations(f), []);
  }
});

test('changed challenge revision prevents signature and commit', async () => {
  let signCalled = false;
  const f = fixture(pending, first, approved, {
    challenge: async () => ({ nonce, revision: 3 }),
    sign: async () => {
      signCalled = true;
    },
  });
  await assert.rejects(
    f.client.authorize({
      action: 'approve',
      targetDeviceId: b,
      confirmation: await fp(second.record),
    }),
    /changed/,
  );
  assert.equal(signCalled, false);
  assert.deepEqual(mutations(f), []);
});

test('lease cancellation after signing prevents commit', async () => {
  const controller = new AbortController();
  const f = fixture(pending, first, approved, {
    sign: async (message) => {
      controller.abort();
      return first.sign(message);
    },
  });
  await assert.rejects(
    f.client.authorize({
      action: 'approve',
      targetDeviceId: b,
      confirmation: await fp(second.record),
      signal: controller.signal,
    }),
    { name: 'AbortError' },
  );
  assert.equal(
    mutations(f).some(([action]) => action === 'commit'),
    false,
  );
});

test('session change immediately before commit prevents transmission', async () => {
  let checks = 0;
  const f = fixture(pending, first, approved, {
    checkIdentity: async () => {
      if (++checks === 3)
        throw Object.assign(new Error('Changed session'), { code: 'SESSION_CHANGED' });
    },
  });
  await assert.rejects(
    f.client.authorize({
      action: 'approve',
      targetDeviceId: b,
      confirmation: await fp(second.record),
    }),
    { code: 'SESSION_CHANGED' },
  );
  assert.deepEqual(
    mutations(f).map(([action]) => action),
    ['challenge', 'sign'],
  );
});

test('ambiguous or unexpected commit result is not retried or accepted', async () => {
  for (const result of [pending, { ...approved, revision: 4 }, { ...approved, requested: [b] }]) {
    const f = fixture(pending, first, result);
    await assert.rejects(
      f.client.authorize({
        action: 'approve',
        targetDeviceId: b,
        confirmation: await fp(second.record),
      }),
    );
    assert.deepEqual(
      mutations(f).map(([action]) => action),
      ['challenge', 'sign', 'commit'],
    );
  }
});

test('state read is bracketed by session checks and status distinguishes retired, pending and migrated', async () => {
  let checks = 0;
  const result = await readAccountDeviceTrust({
    accountId,
    sessionId,
    checkIdentity: async () => {
      checks++;
    },
    readTrust: async () => pending,
    listDevices: async () => devices,
  });
  assert.equal(checks, 2);
  assert.equal(matchingLocalDevice(first.identity, result.devices), first.record);
  assert.equal(deviceAuthorizationStatus(result.trust, first.record), 'Authorized');
  assert.equal(deviceAuthorizationStatus(result.trust, second.record), 'Pending approval');
  assert.equal(deviceAuthorizationStatus(legacy, first.record), 'Migration required');
  assert.equal(deviceAuthorizationStatus(empty, first.record), 'Not enrolled');
  assert.equal(deviceAuthorizationStatus(initialized, second.record), 'Not authorized');
  assert.equal(
    deviceAuthorizationStatus(pending, { ...second.record, status: 'retired' }),
    'Retired',
  );
});

test('HTTP trust methods use same origin, exact fields, validated responses and no-store', async (t) => {
  const calls = [];
  const replies = [pending, { nonce, revision: 2 }, approved, { nonce: 'invalid', revision: 2 }];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push([url, options]);
    return new Response(JSON.stringify(replies.shift()), {
      headers: { 'Content-Type': 'application/json' },
    });
  });
  const fields = {
    sessionId,
    action: 'approve',
    deviceId: a,
    targetDeviceId: b,
    fingerprint: await fp(second.record),
  };
  assert.deepEqual(await getDeviceTrust(), pending);
  assert.deepEqual(await requestDeviceTrustChallenge(fields), { nonce, revision: 2 });
  const signature = first.sign('fixture');
  assert.deepEqual(await commitDeviceTrust(fields, { nonce, signature }), approved);
  await assert.rejects(requestDeviceTrustChallenge(fields), { code: 'INVALID_CRYPTO_RESPONSE' });
  assert.deepEqual(
    calls.map(([url]) => url),
    [
      '/api/crypto/device-trust',
      '/api/crypto/device-trust/challenge',
      '/api/crypto/device-trust/commit',
      '/api/crypto/device-trust/challenge',
    ],
  );
  for (const [, options] of calls) {
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.redirect, 'error');
  }
  assert.deepEqual(JSON.parse(calls[1][1].body), fields);
  assert.deepEqual(JSON.parse(calls[2][1].body), { ...fields, nonce, signature });
});

test('closed engine lease cannot perform account authorization', async () => {
  const peers = createPeerVerification({
    machine: {},
    sdk: {},
    identity: first.identity,
    sessionId,
    storage: {},
    checkIdentity: async () => {
      assert.fail('closed lease must not access authentication');
    },
  });
  await peers.close();
  await assert.rejects(
    peers.deviceTrust.authorize({ action: 'bootstrap' }),
    /Encryption is locked/,
  );
});

test('retirement binds exact confirmed device keys, signer, target and revision; confirms the tombstone', async () => {
  const result = { ...approved, revision: 4, rootDeviceId: b, authorized: [b] };
  let reads = 0;
  const retiredRecord = { ...first.record, status: 'retired' };
  const f = fixture(approved, second, result, {
    readTrust: async () => (++reads === 1 ? approved : result),
    listDevices: async () => (reads === 1 ? devices : [retiredRecord, second.record]),
  });
  assert.deepEqual(
    await f.client.authorize({
      action: 'retire',
      targetDeviceId: a,
      confirmation: 'RETIRE',
      targetKeys: first.record.keys,
    }),
    result,
  );
  const [[, fields], [, message]] = mutations(f);
  assert.equal(fields.fingerprint, await fp(first.record));
  assert.deepEqual(JSON.parse(message), [
    'parallax:account-device-trust:v1',
    accountId,
    b,
    sessionId,
    nonce,
    JSON.stringify(['retire', 3, a, fields.fingerprint]),
  ]);
  assert.equal(matchingLocalDevice(first.identity, [retiredRecord]), null);
  assert.equal(matchingRegisteredDevice(first.identity, [retiredRecord]), retiredRecord);
});

test('retirement rejects wrong confirmation, changed keys, self-retirement, legacy and unapproved signers before signing', async () => {
  for (const [trust, actor, target, confirmation, targetKeys] of [
    [approved, first, b, 'retire', second.record.keys],
    [approved, first, b, 'RETIRE', first.record.keys],
    [approved, first, a, 'RETIRE', first.record.keys],
    [legacy, first, b, 'RETIRE', second.record.keys],
    [pending, second, a, 'RETIRE', first.record.keys],
  ]) {
    const f = fixture(trust, actor);
    await assert.rejects(
      f.client.authorize({ action: 'retire', targetDeviceId: target, confirmation, targetKeys }),
    );
    assert.deepEqual(mutations(f), []);
  }
});

test('retirement rejects wrong resulting ledger or missing retired record without repeating the commit', async () => {
  const correct = { ...approved, revision: 4, authorized: [a] };
  for (const result of [correct, { ...approved, revision: 4 }]) {
    const f = fixture(approved, first, result);
    await assert.rejects(
      f.client.authorize({
        action: 'retire',
        targetDeviceId: b,
        confirmation: 'RETIRE',
        targetKeys: second.record.keys,
      }),
    );
    assert.deepEqual(
      mutations(f).map(([action]) => action),
      ['challenge', 'sign', 'commit'],
    );
  }
});
