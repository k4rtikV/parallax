import test from 'node:test';
import assert from 'node:assert/strict';

import { registerLocalCryptoDevice } from '../src/crypto/cryptoRegistration.js';

import { listCryptoDevices, publishCryptoDevice } from '../src/api/cryptoApi.js';

const ACCOUNT_ID = '0123456789abcdef01234567';

const DEVICE_ID = 'A'.repeat(32);

const SESSION_ID = '01234567-1234-4123-8123-0123456789ab';

const KEYS_UPLOAD = 0;

const IDENTITY = {
  accountId: ACCOUNT_ID,

  deviceId: DEVICE_ID,

  userId: `@${ACCOUNT_ID}:parallax.invalid`,

  keys: {
    ed25519: 'A'.repeat(43),

    curve25519: 'B'.repeat(43),
  },
};

const REGISTERED_DEVICE = {
  deviceId: DEVICE_ID,

  matrixUserId: IDENTITY.userId,

  keys: IDENTITY.keys,

  status: 'pending',

  oneTimeKeyCount: 2,

  createdAt: '2026-12-14T00:00:00.000Z',
};

/*
 * Transport fixtures only.
 * Actual signature verification is covered
 * by the backend integration suite.
 */

const KEY_UPLOAD = {
  device_keys: {
    user_id: IDENTITY.userId,

    device_id: DEVICE_ID,

    keys: {
      [`ed25519:${DEVICE_ID}`]: IDENTITY.keys.ed25519,

      [`curve25519:${DEVICE_ID}`]: IDENTITY.keys.curve25519,
    },
  },

  one_time_keys: {
    'signed_curve25519:one': {
      key: 'fixture-one',
    },

    'signed_curve25519:two': {
      key: 'fixture-two',
    },
  },
};

const SERVER_RESPONSE = {
  device: REGISTERED_DEVICE,

  one_time_key_counts: {
    signed_curve25519: 2,
  },
};

function createUpload(body = KEY_UPLOAD) {
  return {
    id: 'fixture-upload',

    type: KEYS_UPLOAD,

    body: JSON.stringify(body),
  };
}

function createMachine(requests = [createUpload()]) {
  const acknowledged = [];

  return {
    acknowledged,

    async outgoingRequests() {
      return requests;
    },

    async markRequestAsSent(id, type, response) {
      acknowledged.push({
        id,
        type,

        response: JSON.parse(response),
      });
    },
  };
}

function createOptions(overrides = {}) {
  return {
    machine: createMachine(),

    keysUploadType: KEYS_UPLOAD,

    identity: IDENTITY,

    sessionId: SESSION_ID,

    listDevices: async () => [],

    publishDevice: async () => SERVER_RESPONSE,

    ...overrides,
  };
}

function jsonResponse(data, status = 200) {
  return new Response(
    JSON.stringify(data),

    {
      status,

      headers: {
        'Content-Type': 'application/json',
      },
    },
  );
}

/* ========================================
   INITIAL REGISTRATION
   ======================================== */

test('publishes initial SDK keys and acknowledges only after server success', async () => {
  const machine = createMachine([
    createUpload(),

    {
      id: 'unrelated-query',

      type: 1,

      body: '{}',
    },
  ]);

  const options = createOptions({
    machine,

    async publishDevice(payload) {
      assert.equal(machine.acknowledged.length, 0);

      assert.equal(payload.deviceId, DEVICE_ID);

      assert.equal(payload.sessionId, SESSION_ID);

      assert.deepEqual(payload.keyUpload, KEY_UPLOAD);

      return SERVER_RESPONSE;
    },
  });

  const result = await registerLocalCryptoDevice(options);

  assert.deepEqual(result.device, REGISTERED_DEVICE);

  assert.deepEqual(
    machine.acknowledged,

    [
      {
        id: 'fixture-upload',

        type: KEYS_UPLOAD,

        response: {
          one_time_key_counts: {
            signed_curve25519: 2,
          },
        },
      },
    ],
  );
});

/* ========================================
   EXISTING REGISTRATION
   ======================================== */

test('restores an acknowledged device without publishing another bundle', async () => {
  const machine = createMachine([]);

  const result = await registerLocalCryptoDevice(
    createOptions({
      machine,

      listDevices: async () => [REGISTERED_DEVICE],

      async publishDevice() {
        assert.fail('Unexpected replacement upload.');
      },
    }),
  );

  assert.deepEqual(result.device, REGISTERED_DEVICE);

  assert.equal(machine.acknowledged.length, 0);
});

test('retries an unacknowledged initial upload using the original SDK bundle', async () => {
  const machine = createMachine();

  let uploads = 0;

  await registerLocalCryptoDevice(
    createOptions({
      machine,

      listDevices: async () => [REGISTERED_DEVICE],

      async publishDevice(payload) {
        uploads += 1;

        assert.deepEqual(payload.keyUpload, KEY_UPLOAD);

        return SERVER_RESPONSE;
      },
    }),
  );

  assert.equal(uploads, 1);

  assert.equal(machine.acknowledged.length, 1);
});

/* ========================================
   FAILURE HANDLING
   ======================================== */

test('never acknowledges a failed key publication', async () => {
  const machine = createMachine();

  await assert.rejects(
    () =>
      registerLocalCryptoDevice(
        createOptions({
          machine,

          async publishDevice() {
            throw new Error('Database unavailable');
          },
        }),
      ),

    /Database unavailable/,
  );

  assert.equal(machine.acknowledged.length, 0);
});

test('rejects an existing device with different identity keys', async () => {
  await assert.rejects(
    () =>
      registerLocalCryptoDevice(
        createOptions({
          listDevices: async () => [
            {
              ...REGISTERED_DEVICE,

              keys: {
                ...IDENTITY.keys,

                ed25519: 'C'.repeat(43),
              },
            },
          ],

          async publishDevice() {
            assert.fail('Conflicting identity must not upload.');
          },
        }),
      ),

    {
      code: 'CRYPTO_DEVICE_CONFLICT',
    },
  );
});

test('rejects inconsistent server key counts without acknowledging publication', async () => {
  const machine = createMachine();

  await assert.rejects(
    () =>
      registerLocalCryptoDevice(
        createOptions({
          machine,

          publishDevice: async () => ({
            ...SERVER_RESPONSE,

            one_time_key_counts: {
              signed_curve25519: 99,
            },
          }),
        }),
      ),

    /key count does not match/,
  );

  assert.equal(machine.acknowledged.length, 0);
});

test('leaves subsequent key maintenance requests unacknowledged', async () => {
  const machine = createMachine([
    createUpload({
      one_time_keys: KEY_UPLOAD.one_time_keys,
    }),
  ]);

  const result = await registerLocalCryptoDevice(
    createOptions({
      machine,

      listDevices: async () => [REGISTERED_DEVICE],

      async publishDevice() {
        assert.fail('Maintenance is not initial registration.');
      },
    }),
  );

  assert.equal(result.keyMaintenancePending, true);

  assert.equal(machine.acknowledged.length, 0);
});

test('fails closed when an unregistered device has no initial key upload', async () => {
  await assert.rejects(
    () =>
      registerLocalCryptoDevice(
        createOptions({
          machine: createMachine([]),
        }),
      ),

    /No initial key-upload request/,
  );
});

test('does not acknowledge a response after the operation is cancelled', async () => {
  const machine = createMachine();

  const controller = new AbortController();

  await assert.rejects(
    () =>
      registerLocalCryptoDevice(
        createOptions({
          machine,

          signal: controller.signal,

          async publishDevice() {
            controller.abort();

            return SERVER_RESPONSE;
          },
        }),
      ),

    {
      name: 'AbortError',
    },
  );

  assert.equal(machine.acknowledged.length, 0);
});

/* ========================================
   HTTP API CONTRACT
   ======================================== */

test('uses authenticated device endpoints and filters unexpected response fields', async (t) => {
  const responses = [
    jsonResponse({
      devices: [
        {
          ...REGISTERED_DEVICE,

          unexpectedField: 'fixture-secret',
        },
      ],
    }),

    jsonResponse(
      SERVER_RESPONSE,

      201,
    ),
  ];

  const fetchMock = t.mock.method(
    globalThis,

    'fetch',

    async () => responses.shift(),
  );

  const devices = await listCryptoDevices();

  assert.deepEqual(
    devices,

    [REGISTERED_DEVICE],
  );

  const published = await publishCryptoDevice({
    deviceId: DEVICE_ID,

    sessionId: SESSION_ID,

    keyUpload: KEY_UPLOAD,
  });

  assert.deepEqual(published, SERVER_RESPONSE);

  const [getUrl, getOptions] = fetchMock.mock.calls[0].arguments;

  const [putUrl, putOptions] = fetchMock.mock.calls[1].arguments;

  assert.equal(getUrl, '/api/crypto/devices');

  assert.equal(getOptions.method, 'GET');

  assert.equal(putUrl, `/api/crypto/devices/${DEVICE_ID}`);

  assert.equal(putOptions.method, 'PUT');

  assert.equal(putOptions.credentials, 'same-origin');

  assert.equal(putOptions.cache, 'no-store');

  assert.deepEqual(
    JSON.parse(putOptions.body),

    {
      sessionId: SESSION_ID,

      keyUpload: KEY_UPLOAD,
    },
  );
});
