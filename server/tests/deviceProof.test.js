import test from 'node:test';

import assert from 'node:assert/strict';

import { generateKeyPairSync, sign } from 'node:crypto';

import { buildMaintenanceMessage, createDeviceProofStore } from '../src/security/deviceProof.js';

const SCOPE = {
  accountId: '0123456789abcdef01234567',

  deviceId: 'A'.repeat(32),

  sessionId: '01234567-1234-4123-8123-0123456789ab',
};

const FALLBACK_ID = 'signed_curve25519:fallback1';

function base64(bytes) {
  return bytes.toString('base64').replace(/=+$/, '');
}

function createSigner() {
  const pair = generateKeyPairSync('ed25519');

  return {
    signingKey: base64(
      pair.publicKey
        .export({
          format: 'der',
          type: 'spki',
        })
        .subarray(-32),
    ),

    signMessage(message) {
      return base64(
        sign(
          null,

          Buffer.from(message, 'utf8'),

          pair.privateKey,
        ),
      );
    },
  };
}

function createProof({
  store,

  signer = createSigner(),

  scope = SCOPE,

  fallbackId = FALLBACK_ID,

  upload = 'null',
}) {
  const nonce = store.issue(scope, fallbackId);

  const message = buildMaintenanceMessage({
    ...scope,

    nonce,

    fallbackId,

    upload,
  });

  return {
    scope,
    nonce,
    upload,

    signingKey: signer.signingKey,

    signature: signer.signMessage(message),
  };
}

/* ========================================
   VALID PROOF AND SINGLE USE
   ======================================== */

test('accepts a valid device signature and rejects challenge replay', () => {
  const store = createDeviceProofStore();

  const proof = createProof({ store });

  assert.deepEqual(
    store.consume(proof),

    {
      expectedFallbackId: FALLBACK_ID,
    },
  );

  assert.throws(
    () => store.consume(proof),

    {
      code: 'CRYPTO_CHALLENGE_INVALID',
    },
  );
});

/* ========================================
   CHALLENGE EXPIRATION
   ======================================== */

test('rejects expired device challenges', () => {
  let currentTime = 1000;

  const store = createDeviceProofStore({
    now: () => currentTime,
  });

  const proof = createProof({ store });

  currentTime += 120000;

  assert.throws(
    () => store.consume(proof),

    {
      code: 'CRYPTO_CHALLENGE_INVALID',
    },
  );
});

/* ========================================
   IDENTITY AND SESSION BINDING
   ======================================== */

test('rejects challenges transferred to a different account, device or session', () => {
  const store = createDeviceProofStore();

  const proof = createProof({ store });

  for (const scope of [
    {
      ...SCOPE,

      accountId: 'abcdef0123456789abcdef01',
    },

    {
      ...SCOPE,

      deviceId: 'B'.repeat(32),
    },

    {
      ...SCOPE,

      sessionId: '11234567-1234-4123-8123-0123456789ab',
    },
  ]) {
    assert.throws(
      () =>
        store.consume({
          ...proof,
          scope,
        }),

      {
        code: 'CRYPTO_PROOF_INVALID',
      },
    );
  }

  /*
   * Failed attempts must not consume
   * the original valid proof.
   */

  assert.deepEqual(
    store.consume(proof),

    {
      expectedFallbackId: FALLBACK_ID,
    },
  );
});

/* ========================================
   SIGNATURE AND PAYLOAD INTEGRITY
   ======================================== */

test('rejects modified maintenance payloads and signatures from another key', () => {
  const store = createDeviceProofStore();

  const proof = createProof({
    store,

    upload: '{"one_time_keys":{}}',
  });

  assert.throws(
    () =>
      store.consume({
        ...proof,

        upload: '{"fallback_keys":{}}',
      }),

    {
      code: 'CRYPTO_PROOF_INVALID',
    },
  );

  assert.throws(
    () =>
      store.consume({
        ...proof,

        signingKey: createSigner().signingKey,
      }),

    {
      code: 'CRYPTO_PROOF_INVALID',
    },
  );

  assert.deepEqual(
    store.consume(proof),

    {
      expectedFallbackId: FALLBACK_ID,
    },
  );
});

/* ========================================
   BOUNDED MEMORY
   ======================================== */

test('enforces challenge capacity and releases expired entries', () => {
  let currentTime = 1000;

  const store = createDeviceProofStore({
    now: () => currentTime,

    limit: 2,
  });

  store.issue(SCOPE, FALLBACK_ID);

  store.issue(SCOPE, null);

  assert.throws(
    () => store.issue(SCOPE, null),

    {
      code: 'CRYPTO_CHALLENGE_BUSY',
    },
  );

  currentTime += 120000;

  assert.equal(
    store.issue(SCOPE, null).length,

    43,
  );
});
