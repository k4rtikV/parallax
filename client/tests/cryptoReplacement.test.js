import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createCryptoIdentity,
  saveCryptoIdentity,
  readCryptoIdentity,
  getMetadataKey,
} from '../src/crypto/cryptoIdentity.js';
import {
  archiveCryptoIdentity,
  retireLocalCryptoIdentity,
} from '../src/crypto/cryptoReplacement.js';
import { registerLocalCryptoDevice } from '../src/crypto/cryptoRegistration.js';
import { retireRegisteredCryptoDevice } from '../src/api/cryptoApi.js';

const accountId = '0123456789abcdef01234567';
const otherId = '0123456789abcdef01234568';
const sessionId = '01234567-1234-4123-8123-0123456789ab';

function setup() {
  const map = new Map();
  const storage = {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key),
  };
  const keys = { ed25519: 'A'.repeat(43), curve25519: 'B'.repeat(43) };
  const identity = saveCryptoIdentity(
    accountId,
    { ...createCryptoIdentity(accountId), keys },
    storage,
  );
  const other = saveCryptoIdentity(otherId, { ...createCryptoIdentity(otherId), keys }, storage);
  return { identity, other, storage, map };
}

test('archive preserves old public metadata and other account, clearing only the confirmed active device', () => {
  const { identity, other, storage } = setup();
  assert.throws(() => archiveCryptoIdentity(accountId, other.deviceId, storage));
  assert.deepEqual(readCryptoIdentity(accountId, storage), identity);
  archiveCryptoIdentity(accountId, identity.deviceId, storage);
  assert.equal(readCryptoIdentity(accountId, storage), null);
  assert.deepEqual(
    JSON.parse(
      storage.getItem('parallax:crypto:retired:v1:' + accountId + ':' + identity.deviceId),
    ),
    identity,
  );
  assert.deepEqual(readCryptoIdentity(otherId, storage), other);
});

test('server failure and stale identity never remove active metadata; confirmed retirement archives after both checks', async () => {
  const { identity, storage } = setup();
  let releases = 0;
  let checks = 0;
  let requests = 0;
  const options = {
    accountId,
    sessionId,
    deviceId: identity.deviceId,
    password: 'test-password',
    storage,
    acquireOwnership: async () => async () => {
      releases++;
    },
    checkIdentity: async () => {
      checks++;
    },
    retireDevice: async () => {
      requests++;
      throw new Error('server error');
    },
  };
  await assert.rejects(() => retireLocalCryptoIdentity(options), /server error/);
  assert.deepEqual(readCryptoIdentity(accountId, storage), identity);
  assert.equal(releases, 1);
  options.retireDevice = async () => {
    requests++;
  };
  options.checkIdentity = async () => {
    checks++;
    if (checks === 3) throw new Error('stale session');
  };
  await assert.rejects(() => retireLocalCryptoIdentity(options), /stale session/);
  assert.deepEqual(readCryptoIdentity(accountId, storage), identity);
  options.checkIdentity = async () => {
    checks++;
  };
  await retireLocalCryptoIdentity(options);
  assert.equal(storage.getItem(getMetadataKey(accountId)), null);
  assert.equal(releases, 3);
  assert.equal(requests, 3);
});

test('retired local device cannot re-register even with the old passphrase', async () => {
  const { identity } = setup();
  await assert.rejects(
    () =>
      registerLocalCryptoDevice({
        identity,
        sessionId,
        keysUploadType: 0,
        machine: {
          outgoingRequests() {
            throw new Error('must not run');
          },
        },
        listDevices: async () => [
          {
            deviceId: identity.deviceId,
            matrixUserId: identity.userId,
            keys: identity.keys,
            status: 'retired',
          },
        ],
      }),
    { code: 'CRYPTO_DEVICE_RETIRED' },
  );
});

test('retirement transport sends account password only to the bound device and confirms response', async (t) => {
  const { identity } = setup();
  const mock = t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(JSON.stringify({ deviceId: identity.deviceId, retired: true, sessionId })),
  );
  assert.equal(
    await retireRegisteredCryptoDevice({
      deviceId: identity.deviceId,
      sessionId,
      password: 'test-account-password',
    }),
    true,
  );
  const [url, opts] = mock.mock.calls[0].arguments;
  assert.equal(url, '/api/crypto/devices/' + identity.deviceId + '/retire');
  assert.deepEqual(JSON.parse(opts.body), {
    sessionId,
    password: 'test-account-password',
    confirm: 'RETIRE',
  });
});
