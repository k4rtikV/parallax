const VERSION = 1;

const ACCOUNT_PATTERN = /^[a-f0-9]{24}$/;
const DEVICE_PATTERN = /^[A-F0-9]{32}$/;
const KEY_PATTERN = /^[A-Za-z0-9+/]{43}$/;

export const MIN_CRYPTO_PASSPHRASE_LENGTH = 15;

function validateAccountId(accountId) {
  if (typeof accountId !== 'string' || !ACCOUNT_PATTERN.test(accountId)) {
    throw new Error('Invalid cryptographic account identity.');
  }
}

export function getMetadataKey(accountId) {
  validateAccountId(accountId);

  return `parallax:crypto:metadata:v1:${accountId}`;
}

export function getOwnershipLockName(accountId) {
  validateAccountId(accountId);

  return `parallax:crypto:ownership:v1:${accountId}`;
}

/* ========================================
   CRYPTOGRAPHIC DEVICE IDENTITY
   ======================================== */

export function createCryptoIdentity(accountId) {
  validateAccountId(accountId);

  const deviceId = crypto.randomUUID().replaceAll('-', '').toUpperCase();

  return {
    version: VERSION,
    accountId,

    userId: `@${accountId}:parallax.invalid`,

    deviceId,

    storeName: `parallax-crypto-v1-${accountId}-${deviceId}`,
  };
}

/* ========================================
   PUBLIC METADATA VALIDATION
   ======================================== */

export function validateCryptoIdentity(accountId, metadata) {
  validateAccountId(accountId);

  const valid =
    metadata?.version === VERSION &&
    metadata.accountId === accountId &&
    metadata.userId === `@${accountId}:parallax.invalid` &&
    typeof metadata.deviceId === 'string' &&
    DEVICE_PATTERN.test(metadata.deviceId) &&
    metadata.storeName === `parallax-crypto-v1-${accountId}-${metadata.deviceId}` &&
    typeof metadata.keys?.ed25519 === 'string' &&
    KEY_PATTERN.test(metadata.keys.ed25519) &&
    typeof metadata.keys?.curve25519 === 'string' &&
    KEY_PATTERN.test(metadata.keys.curve25519);

  if (!valid) {
    throw new Error(
      'Stored cryptographic identity is invalid. Automatic replacement is prohibited.',
    );
  }

  return {
    version: metadata.version,
    accountId: metadata.accountId,
    userId: metadata.userId,
    deviceId: metadata.deviceId,
    storeName: metadata.storeName,

    keys: {
      ed25519: metadata.keys.ed25519,
      curve25519: metadata.keys.curve25519,
    },
  };
}

/* ========================================
   READ PUBLIC METADATA
   ======================================== */

export function readCryptoIdentity(accountId, storage = globalThis.localStorage) {
  const raw = storage.getItem(getMetadataKey(accountId));

  if (raw === null) {
    return null;
  }

  let metadata;

  try {
    metadata = JSON.parse(raw);
  } catch {
    throw new Error('Stored cryptographic metadata is corrupted.');
  }

  return validateCryptoIdentity(accountId, metadata);
}

/* ========================================
   SAVE PUBLIC METADATA
   ======================================== */

export function saveCryptoIdentity(accountId, metadata, storage = globalThis.localStorage) {
  if (readCryptoIdentity(accountId, storage)) {
    throw new Error('An existing cryptographic identity cannot be overwritten.');
  }

  const validated = validateCryptoIdentity(accountId, metadata);

  storage.setItem(getMetadataKey(accountId), JSON.stringify(validated));

  return validated;
}

/* ========================================
   PASSPHRASE VALIDATION
   ======================================== */

export function validateCryptoPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || !passphrase.isWellFormed()) {
    throw new Error('Invalid encryption passphrase.');
  }

  const length = Array.from(passphrase).length;

  if (length < MIN_CRYPTO_PASSPHRASE_LENGTH || length > 128) {
    throw new Error('Use an encryption passphrase between 15 and 128 characters.');
  }

  return passphrase;
}
