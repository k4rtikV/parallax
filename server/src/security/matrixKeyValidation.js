import { createPublicKey, createHash, verify } from 'node:crypto';

import { ApiError } from '../errors/ApiError.js';

const ACCOUNT_PATTERN = /^[a-f0-9]{24}$/;

const DEVICE_PATTERN = /^[A-F0-9]{32}$/;

const KEY_ID_PATTERN = /^signed_curve25519:[A-Za-z0-9+/_=-]{1,128}$/;

const MAX_ONE_TIME_KEYS = 200;

const SUPPORTED_ALGORITHMS = ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'];

/*
 * Standard SubjectPublicKeyInfo encoding
 * prefix for a raw Ed25519 public key.
 */

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function invalidBundle() {
  return new ApiError(400, 'INVALID_CRYPTO_KEY_BUNDLE', 'The cryptographic key bundle is invalid.');
}

function invalidSignature() {
  return new ApiError(
    400,
    'INVALID_CRYPTO_SIGNATURE',
    'A cryptographic signature could not be verified.',
  );
}

function assert(condition) {
  if (!condition) {
    throw invalidBundle();
  }
}

function isRecord(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
  );
}

function hasExactFields(value, required, optional = []) {
  if (!isRecord(value)) {
    return false;
  }

  const allowed = new Set([...required, ...optional]);

  return (
    required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => allowed.has(key))
  );
}

/* ========================================
   CANONICAL BASE64 VALIDATION
   ======================================== */

function decodeBase64(value, length) {
  assert(typeof value === 'string' && /^[A-Za-z0-9+/]+$/.test(value));

  const decoded = Buffer.from(value, 'base64');

  assert(decoded.length === length && decoded.toString('base64').replace(/=+$/, '') === value);

  return decoded;
}

/* ========================================
   MATRIX CANONICAL JSON
   ======================================== */

/*
 * This encoder supports the restricted
 * ASCII-keyed objects used by our validated
 * Matrix key-upload payloads.
 *
 * It is not a general-purpose implementation
 * for arbitrary Matrix events.
 */

export function canonicalJson(value) {
  if (value === null) {
    return 'null';
  }

  if (typeof value === 'string' || typeof value === 'boolean') {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }

  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`;
  }

  throw invalidBundle();
}

/* ========================================
   MATRIX SIGNATURE VERIFICATION
   ======================================== */

function verifySignedObject(object, userId, deviceId, publicKey) {
  const signatureName = `ed25519:${deviceId}`;

  assert(hasExactFields(object.signatures, [userId]));

  assert(hasExactFields(object.signatures[userId], [signatureName]));

  const signature = decodeBase64(object.signatures[userId][signatureName], 64);

  /*
   * Matrix signed JSON excludes top-level
   * signatures and unsigned fields from
   * the signed representation.
   */

  const signedContent = Object.fromEntries(
    Object.entries(object).filter(([key]) => key !== 'signatures' && key !== 'unsigned'),
  );

  const encoded = Buffer.from(canonicalJson(signedContent), 'utf8');

  if (!verify(null, encoded, publicKey, signature)) {
    throw invalidSignature();
  }
}

/* ========================================
   SIGNED ONE-TIME AND FALLBACK KEYS
   ======================================== */

function validateSignedKeys({ keys, userId, deviceId, publicKey, fallback, seenKeys }) {
  assert(isRecord(keys));

  const entries = Object.entries(keys);

  assert(entries.length <= (fallback ? 1 : MAX_ONE_TIME_KEYS));

  if (!fallback) {
    assert(entries.length > 0);
  }

  const validated = {};

  for (const [keyId, object] of entries) {
    assert(KEY_ID_PATTERN.test(keyId));

    assert(hasExactFields(object, ['key', 'signatures'], ['fallback']));

    if (fallback) {
      assert(object.fallback === true);
    } else {
      assert(object.fallback === undefined || object.fallback === false);
    }

    const rawKey = decodeBase64(object.key, 32);

    assert(!rawKey.every((byte) => byte === 0));

    assert(!seenKeys.has(object.key));

    seenKeys.add(object.key);

    verifySignedObject(object, userId, deviceId, publicKey);

    validated[keyId] = structuredClone(object);
  }

  return validated;
}

/* ========================================
   COMPLETE INITIAL KEY BUNDLE
   ======================================== */

export function validateInitialKeyBundle({ accountId, deviceId, payload }) {
  assert(ACCOUNT_PATTERN.test(accountId));

  assert(DEVICE_PATTERN.test(deviceId));

  assert(
    hasExactFields(
      payload,

      ['device_keys', 'one_time_keys'],

      ['fallback_keys'],
    ),
  );

  const matrixUserId = `@${accountId}:parallax.invalid`;

  const deviceKeys = payload.device_keys;

  assert(hasExactFields(deviceKeys, ['user_id', 'device_id', 'algorithms', 'keys', 'signatures']));

  assert(deviceKeys.user_id === matrixUserId && deviceKeys.device_id === deviceId);

  assert(
    Array.isArray(deviceKeys.algorithms) &&
      deviceKeys.algorithms.length === SUPPORTED_ALGORITHMS.length &&
      SUPPORTED_ALGORITHMS.every((algorithm) => deviceKeys.algorithms.includes(algorithm)),
  );

  const signingKeyId = `ed25519:${deviceId}`;

  const agreementKeyId = `curve25519:${deviceId}`;

  assert(hasExactFields(deviceKeys.keys, [signingKeyId, agreementKeyId]));

  const signingKey = deviceKeys.keys[signingKeyId];

  const agreementKey = deviceKeys.keys[agreementKeyId];

  const rawSigningKey = decodeBase64(signingKey, 32);

  const rawAgreementKey = decodeBase64(agreementKey, 32);

  assert(
    !rawSigningKey.every((byte) => byte === 0) && !rawAgreementKey.every((byte) => byte === 0),
  );

  const publicKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawSigningKey]),

    format: 'der',

    type: 'spki',
  });

  verifySignedObject(deviceKeys, matrixUserId, deviceId, publicKey);

  const seenKeys = new Set([agreementKey]);

  const oneTimeKeys = validateSignedKeys({
    keys: payload.one_time_keys,
    userId: matrixUserId,
    deviceId,
    publicKey,
    fallback: false,
    seenKeys,
  });

  const fallbackKeys = validateSignedKeys({
    keys: payload.fallback_keys ?? {},
    userId: matrixUserId,
    deviceId,
    publicKey,
    fallback: true,
    seenKeys,
  });

  for (const keyId of Object.keys(fallbackKeys)) {
    assert(!Object.hasOwn(oneTimeKeys, keyId));
  }

  const validatedDeviceKeys = structuredClone(deviceKeys);

  const bundleDigest = createHash('sha256')
    .update(
      canonicalJson({
        device_keys: validatedDeviceKeys,

        one_time_keys: oneTimeKeys,

        fallback_keys: fallbackKeys,
      }),
    )
    .digest('hex');

  return {
    matrixUserId,

    signingKey,

    agreementKey,

    deviceKeys: validatedDeviceKeys,

    oneTimeKeys,

    fallbackKeys,

    oneTimeKeyCount: Object.keys(oneTimeKeys).length,

    bundleDigest,
  };
}
