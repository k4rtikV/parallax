import test from 'node:test';

import assert from 'node:assert/strict';

import {
  initAsync,
  OlmMachine,
  UserId,
  DeviceId,
  DeviceLists,
  RequestType,
} from '@matrix-org/matrix-sdk-crypto-wasm';

import {
  maintainCryptoKeys,
  validateInventory,
  buildMaintenanceMessage,
} from '../src/crypto/cryptoMaintenance.js';

import {
  createDeviceProofStore,
  buildMaintenanceMessage as serverMessage,
} from '../../server/src/security/deviceProof.js';

import {
  validateInitialKeyBundle,
  validateKeyReplenishment,
} from '../../server/src/security/matrixKeyValidation.js';

const ACCOUNT_ID = '0123456789abcdef01234567';

const DEVICE_ID = 'A'.repeat(32);

const SESSION_ID = '01234567-1234-4123-8123-0123456789ab';

const IDENTITY = {
  accountId: ACCOUNT_ID,

  deviceId: DEVICE_ID,

  userId: `@${ACCOUNT_ID}:parallax.invalid`,
};

const SCOPE = {
  accountId: ACCOUNT_ID,
  deviceId: DEVICE_ID,
  sessionId: SESSION_ID,
};

const NONCE = 'A'.repeat(43);

const INVENTORY = {
  revision: 0,

  availableOneTimeKeys: 50,

  fallbackKeyId: 'signed_curve25519:fallback1',

  fallbackUsed: false,

  totalRecordedKeys: 51,
};

const SDK = {
  DeviceLists,

  RequestType,
};

/* ========================================
   MOCK MACHINE AND TRANSPORT
   ======================================== */

function createMockMachine(requests = []) {
  const synchronized = [];

  const acknowledged = [];

  const signedMessages = [];

  return {
    synchronized,
    acknowledged,
    signedMessages,

    async receiveSyncChanges(events, _devices, counts, unusedFallbackKeys) {
      synchronized.push({
        events,

        counts: Object.fromEntries(counts),

        unusedFallbackKeys: [...unusedFallbackKeys],
      });

      return [];
    },

    async outgoingRequests() {
      return requests;
    },

    async sign(message) {
      signedMessages.push(message);

      return {
        asJSON() {
          return JSON.stringify({
            [IDENTITY.userId]: {
              [`ed25519:${DEVICE_ID}`]: 'A'.repeat(86),
            },
          });
        },
      };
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

function maintenanceResponse(inventory = INVENTORY) {
  return {
    inventory,

    one_time_key_counts: {
      signed_curve25519: inventory.availableOneTimeKeys,
    },
  };
}

function createOptions(overrides = {}) {
  return {
    machine: createMockMachine(),

    sdk: SDK,

    identity: IDENTITY,

    sessionId: SESSION_ID,

    async request(path) {
      if (path.endsWith('/challenge')) {
        return {
          nonce: NONCE,

          inventory: INVENTORY,
        };
      }

      return maintenanceResponse();
    },

    ...overrides,
  };
}

function createUpload() {
  return {
    id: 'maintenance-fixture',

    type: RequestType.KeysUpload,

    body: JSON.stringify({
      one_time_keys: {
        'signed_curve25519:fixture': {
          key: 'mock-key',
        },
      },
    }),
  };
}

/* ========================================
   INVENTORY VALIDATION
   ======================================== */

test('validates server inventory and rejects invalid counts', () => {
  assert.deepEqual(
    validateInventory(INVENTORY),

    INVENTORY,
  );

  for (const inventory of [
    {
      ...INVENTORY,

      availableOneTimeKeys: -1,
    },

    {
      ...INVENTORY,

      availableOneTimeKeys: 201,
    },

    {
      ...INVENTORY,

      fallbackKeyId: null,

      fallbackUsed: true,
    },

    {
      ...INVENTORY,

      totalRecordedKeys: 49,
    },
  ]) {
    assert.throws(
      () => validateInventory(inventory),

      {
        code: 'INVALID_CRYPTO_RESPONSE',
      },
    );
  }
});

/* ========================================
   PROOF WITHOUT KEY REPLENISHMENT
   ======================================== */

test('synchronizes actual server counts and proves possession without inventing an upload', async () => {
  const machine = createMockMachine();

  const result = await maintainCryptoKeys(
    createOptions({
      machine,

      async request(path, body) {
        if (path.endsWith('/challenge')) {
          assert.deepEqual(
            body,

            {
              sessionId: SESSION_ID,
            },
          );

          return {
            nonce: NONCE,

            inventory: INVENTORY,
          };
        }

        assert.equal(
          body.upload,

          'null',
        );

        assert.equal(
          body.nonce,

          NONCE,
        );

        return maintenanceResponse();
      },
    }),
  );

  assert.equal(
    result.proofVerified,

    true,
  );

  assert.equal(
    result.uploadedKeys,

    false,
  );

  assert.deepEqual(
    machine.synchronized,

    [
      {
        events: '[]',

        counts: {
          signed_curve25519: 50,
        },

        unusedFallbackKeys: ['signed_curve25519'],
      },
    ],
  );

  assert.equal(
    machine.acknowledged.length,

    0,
  );

  const message = {
    ...SCOPE,

    nonce: NONCE,

    fallbackId: INVENTORY.fallbackKeyId,

    upload: 'null',
  };

  assert.equal(
    machine.signedMessages[0],

    serverMessage(message),
  );

  assert.equal(
    buildMaintenanceMessage(message),

    serverMessage(message),
  );
});

/* ========================================
   ACKNOWLEDGE PERSISTED MAINTENANCE
   ======================================== */

test('acknowledges replenishment only after successful maintenance', async () => {
  const upload = createUpload();

  const machine = createMockMachine([upload]);

  const result = await maintainCryptoKeys(
    createOptions({
      machine,

      async request(path, body) {
        if (path.endsWith('/challenge')) {
          return {
            nonce: NONCE,

            inventory: {
              ...INVENTORY,

              availableOneTimeKeys: 49,
            },
          };
        }

        assert.equal(
          machine.acknowledged.length,

          0,
        );

        assert.equal(
          body.upload,

          upload.body,
        );

        return maintenanceResponse({
          ...INVENTORY,

          revision: 1,

          totalRecordedKeys: 52,
        });
      },
    }),
  );

  assert.equal(
    result.uploadedKeys,

    true,
  );

  assert.deepEqual(
    machine.acknowledged,

    [
      {
        id: upload.id,

        type: upload.type,

        response: {
          one_time_key_counts: {
            signed_curve25519: 50,
          },
        },
      },
    ],
  );
});

/* ========================================
   FAILED AND INCONSISTENT RESPONSES
   ======================================== */

test('does not acknowledge failed or inconsistent maintenance responses', async () => {
  for (const fail of [
    async () => {
      throw new Error('Maintenance failed');
    },

    async () => ({
      inventory: INVENTORY,

      one_time_key_counts: {
        signed_curve25519: 99,
      },
    }),
  ]) {
    const machine = createMockMachine([createUpload()]);

    await assert.rejects(() =>
      maintainCryptoKeys(
        createOptions({
          machine,

          async request(path) {
            if (path.endsWith('/challenge')) {
              return {
                nonce: NONCE,

                inventory: INVENTORY,
              };
            }

            return fail();
          },
        }),
      ),
    );

    assert.equal(
      machine.acknowledged.length,

      0,
    );
  }
});

/* ========================================
   REAL MATRIX WASM INTEROPERABILITY
   ======================================== */

test(
  'actual Matrix WASM signs device proof and generates valid replenishment keys',

  { timeout: 30000 },

  async () => {
    await initAsync();

    const machine = await OlmMachine.initialize(
      new UserId(IDENTITY.userId),

      new DeviceId(DEVICE_ID),
    );

    try {
      /*
       * Register a synthetic in-memory
       * device using the real SDK.
       */

      const initialRequests = await machine.outgoingRequests();

      let registered;

      try {
        const initialUpload = initialRequests.find(
          (request) => request.type === RequestType.KeysUpload,
        );

        assert.ok(initialUpload);

        registered = validateInitialKeyBundle({
          accountId: ACCOUNT_ID,

          deviceId: DEVICE_ID,

          payload: JSON.parse(initialUpload.body),
        });

        await machine.markRequestAsSent(
          initialUpload.id,

          initialUpload.type,

          JSON.stringify({
            one_time_key_counts: {
              signed_curve25519: registered.oneTimeKeyCount,
            },
          }),
        );
      } finally {
        for (const request of initialRequests) {
          request.free?.();
        }
      }

      const fallbackId = Object.keys(registered.fallbackKeys)[0] ?? null;

      /*
       * Simulate exhausted server inventory
       * without touching any real database
       * or the user's registered device.
       */

      const depleted = {
        revision: 1,

        availableOneTimeKeys: 0,

        fallbackKeyId: fallbackId,

        fallbackUsed: fallbackId !== null,

        totalRecordedKeys: registered.oneTimeKeyCount + (fallbackId === null ? 0 : 1),
      };

      const store = createDeviceProofStore();

      const result = await maintainCryptoKeys({
        machine,

        sdk: SDK,

        identity: IDENTITY,

        sessionId: SESSION_ID,

        async request(path, body) {
          if (path.endsWith('/challenge')) {
            return {
              nonce: store.issue(SCOPE, fallbackId),

              inventory: depleted,
            };
          }

          /*
           * Verify the actual WASM
           * device signature with Node.
           */

          const proof = store.consume({
            scope: SCOPE,

            nonce: body.nonce,

            upload: body.upload,

            signature: body.signature,

            signingKey: registered.signingKey,
          });

          assert.equal(
            proof.expectedFallbackId,

            fallbackId,
          );

          /*
           * Validate actual SDK-generated
           * replacement signed public keys.
           */

          const replenishment = validateKeyReplenishment({
            device: {
              userId: ACCOUNT_ID,

              deviceId: DEVICE_ID,

              matrixUserId: registered.matrixUserId,

              signingKey: registered.signingKey,

              agreementKey: registered.agreementKey,

              deviceKeys: JSON.stringify(registered.deviceKeys),
            },

            payload: JSON.parse(body.upload),
          });

          const freshCount = Object.keys(replenishment.oneTimeKeys).length;

          assert.ok(
            freshCount > 0,

            'Expected actual SDK replenishment.',
          );

          const newFallbackId = Object.keys(replenishment.fallbackKeys)[0] ?? fallbackId;

          return maintenanceResponse({
            revision: 2,

            availableOneTimeKeys: freshCount,

            fallbackKeyId: newFallbackId,

            fallbackUsed: false,

            totalRecordedKeys:
              depleted.totalRecordedKeys +
              freshCount +
              Object.keys(replenishment.fallbackKeys).length,
          });
        },
      });

      assert.equal(
        result.proofVerified,

        true,
      );

      assert.equal(
        result.uploadedKeys,

        true,
      );

      assert.ok(result.inventory.availableOneTimeKeys > 0);
    } finally {
      machine.close();
    }
  },
);
