import CryptoDevice, { CRYPTO_KEY_LIMITS } from '../models/CryptoDevice.js';

import {
  canonicalJson,
  signedKeyDigest,
  validateInitialKeyBundle,
  validateKeyReplenishment,
} from '../security/matrixKeyValidation.js';

import { ApiError } from '../errors/ApiError.js';

const MAX_RETRIES = 32;

const ACCOUNT_PATTERN = /^[a-f0-9]{24}$/;
const DEVICE_PATTERN = /^[A-F0-9]{32}$/;

const KEY_ID_PATTERN = /^signed_curve25519:[A-Za-z0-9+/_=-]{1,128}$/;

const KEY_PATTERN = /^[A-Za-z0-9+/]{43}$/;
const DIGEST_PATTERN = /^[a-f0-9]{64}$/;

function inventoryCorrupted() {
  return new ApiError(
    500,
    'CRYPTO_INVENTORY_CORRUPTED',
    'The cryptographic key inventory could not be validated.',
  );
}

function inventoryBusy() {
  return new ApiError(
    503,
    'CRYPTO_INVENTORY_BUSY',
    'The cryptographic key inventory is busy. Try again shortly.',
  );
}

function keyConflict() {
  return new ApiError(
    409,
    'CRYPTO_KEY_CONFLICT',
    'A cryptographic key identifier or public key has already been used.',
  );
}

function inventoryFull() {
  return new ApiError(
    409,
    'CRYPTO_KEY_INVENTORY_FULL',
    'The cryptographic key inventory has reached its capacity.',
  );
}

function fallbackChanged() {
  return new ApiError(
    409,
    'CRYPTO_FALLBACK_CHANGED',
    'The current fallback key has changed. Refresh the inventory before rotating it.',
  );
}

/* ========================================
   INVENTORY RECORDS
   ======================================== */

function createEntry(id, signedKey, kind) {
  return {
    id,
    key: signedKey.key,
    digest: signedKeyDigest(signedKey),
    kind,

    state: kind === 'one-time' ? 'available' : 'fallback-ready',

    signedJson: canonicalJson(signedKey),
  };
}

/*
 * Matrix fallback keys and one-time keys
 * have independent identifier namespaces.
 *
 * Preserve the original protocol key ID.
 * Use the composite identity internally.
 */

function getEntryIdentity(entry) {
  return `${entry.kind}:${entry.id}`;
}

function isActiveFallback(entry) {
  return (
    entry.kind === 'fallback' &&
    (entry.state === 'fallback-ready' || entry.state === 'fallback-used')
  );
}

function getActiveFallback(entries) {
  return entries.find(isActiveFallback) ?? null;
}

function availableCount(entries) {
  return entries.filter((entry) => entry.kind === 'one-time' && entry.state === 'available').length;
}

function summarizeInventory(revision, entries) {
  const fallback = getActiveFallback(entries);

  return {
    revision,

    availableOneTimeKeys: availableCount(entries),

    fallbackKeyId: fallback?.id ?? null,

    fallbackUsed: fallback?.state === 'fallback-used',

    totalRecordedKeys: entries.length,
  };
}

/* ========================================
   STORED INVENTORY VALIDATION
   ======================================== */

function validateStoredInventory(device) {
  const revision = device.inventoryRevision;
  const entries = device.keyInventory?.entries;

  if (
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    !Array.isArray(entries) ||
    entries.length > CRYPTO_KEY_LIMITS.lifetimeKeyRecords
  ) {
    throw inventoryCorrupted();
  }

  /*
   * IDs are unique within their key type.
   * Public key material is unique across
   * the entire device inventory.
   */

  const identities = new Set();

  const keys = new Set([device.agreementKey]);

  let activeFallbacks = 0;

  for (const entry of entries) {
    if (
      !entry ||
      typeof entry.id !== 'string' ||
      !KEY_ID_PATTERN.test(entry.id) ||
      typeof entry.key !== 'string' ||
      !KEY_PATTERN.test(entry.key) ||
      typeof entry.digest !== 'string' ||
      !DIGEST_PATTERN.test(entry.digest)
    ) {
      throw inventoryCorrupted();
    }

    const validState =
      entry.kind === 'one-time'
        ? ['available', 'consumed'].includes(entry.state)
        : entry.kind === 'fallback' &&
          ['fallback-ready', 'fallback-used', 'retired'].includes(entry.state);

    if (!validState) {
      throw inventoryCorrupted();
    }

    const identity = getEntryIdentity(entry);

    if (identities.has(identity) || keys.has(entry.key)) {
      throw inventoryCorrupted();
    }

    identities.add(identity);
    keys.add(entry.key);

    if (isActiveFallback(entry)) {
      activeFallbacks += 1;
    }

    const requiresSignedKey = entry.state === 'available' || isActiveFallback(entry);

    if (requiresSignedKey) {
      if (typeof entry.signedJson !== 'string') {
        throw inventoryCorrupted();
      }

      try {
        const signedKey = JSON.parse(entry.signedJson);

        const correctKind =
          entry.kind === 'fallback'
            ? signedKey.fallback === true
            : signedKey.fallback === undefined || signedKey.fallback === false;

        if (
          !correctKind ||
          signedKey.key !== entry.key ||
          signedKeyDigest(signedKey) !== entry.digest
        ) {
          throw inventoryCorrupted();
        }
      } catch {
        throw inventoryCorrupted();
      }
    } else if (Object.hasOwn(entry, 'signedJson')) {
      throw inventoryCorrupted();
    }
  }

  if (activeFallbacks > 1 || availableCount(entries) > CRYPTO_KEY_LIMITS.availableOneTimeKeys) {
    throw inventoryCorrupted();
  }

  return {
    revision,
    entries,
  };
}

/* ========================================
   LAZY MIGRATION OF EXISTING DEVICES
   ======================================== */

function createInitialInventory(device) {
  let bundle;

  try {
    bundle = validateInitialKeyBundle({
      accountId: String(device.userId),
      deviceId: device.deviceId,

      payload: {
        device_keys: JSON.parse(device.deviceKeys),

        one_time_keys: JSON.parse(device.oneTimeKeys),

        fallback_keys: JSON.parse(device.fallbackKeys),
      },
    });
  } catch {
    throw inventoryCorrupted();
  }

  if (
    bundle.bundleDigest !== device.bundleDigest ||
    bundle.signingKey !== device.signingKey ||
    bundle.agreementKey !== device.agreementKey ||
    bundle.matrixUserId !== device.matrixUserId ||
    bundle.oneTimeKeyCount !== device.oneTimeKeyCount
  ) {
    throw inventoryCorrupted();
  }

  const entries = [];

  for (const [id, signedKey] of Object.entries(bundle.oneTimeKeys)) {
    entries.push(createEntry(id, signedKey, 'one-time'));
  }

  for (const [id, signedKey] of Object.entries(bundle.fallbackKeys)) {
    entries.push(createEntry(id, signedKey, 'fallback'));
  }

  return { entries };
}

async function readDevice({ userId, deviceId, model }) {
  if (
    !ACCOUNT_PATTERN.test(String(userId)) ||
    typeof deviceId !== 'string' ||
    !DEVICE_PATTERN.test(deviceId)
  ) {
    throw new ApiError(
      400,
      'INVALID_CRYPTO_DEVICE_ID',
      'The cryptographic device identity is invalid.',
    );
  }

  const device = await model
    .findOne({
      userId,
      deviceId,
      status: 'pending',
    })
    .select('+deviceKeys +oneTimeKeys +fallbackKeys +bundleDigest +inventoryRevision +keyInventory')
    .lean();

  if (!device) {
    throw new ApiError(404, 'CRYPTO_DEVICE_NOT_FOUND', 'The cryptographic device was not found.');
  }

  return device;
}

async function loadInventory(options) {
  const { model } = options;

  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const device = await readDevice(options);

    const hasRevision = device.inventoryRevision !== undefined;

    const hasInventory = device.keyInventory !== undefined;

    if (hasRevision && hasInventory) {
      return {
        device,

        ...validateStoredInventory(device),
      };
    }

    if (hasRevision || hasInventory) {
      throw inventoryCorrupted();
    }

    const initial = createInitialInventory(device);

    /*
     * Never rebuild an initialized inventory
     * from the original registration bundle.
     */

    const result = await model.updateOne(
      {
        _id: device._id,
        status: 'pending',

        inventoryRevision: {
          $exists: false,
        },

        keyInventory: {
          $exists: false,
        },
      },

      {
        $set: {
          inventoryRevision: 0,
          keyInventory: initial,
        },
      },

      {
        runValidators: true,
      },
    );

    if (!result.acknowledged) {
      throw inventoryBusy();
    }
  }

  throw inventoryBusy();
}

/* ========================================
   ATOMIC INVENTORY UPDATE
   ======================================== */

async function commitInventory({ model, device, revision, entries }) {
  if (!Number.isSafeInteger(revision + 1)) {
    throw inventoryFull();
  }

  const result = await model.updateOne(
    {
      _id: device._id,
      userId: device.userId,
      deviceId: device.deviceId,
      status: 'pending',

      inventoryRevision: revision,
    },

    {
      $set: {
        inventoryRevision: revision + 1,

        keyInventory: {
          entries,
        },
      },
    },

    {
      runValidators: true,
    },
  );

  if (!result.acknowledged) {
    throw inventoryBusy();
  }

  return result.matchedCount === 1;
}

/* ========================================
   INTERNAL INVENTORY STATUS
   ======================================== */

export async function getCryptoKeyInventory({ userId, deviceId, model = CryptoDevice }) {
  const inventory = await loadInventory({
    userId,
    deviceId,
    model,
  });

  return summarizeInventory(inventory.revision, inventory.entries);
}

/* ========================================
   INTERNAL ATOMIC KEY CLAIM

   Authorization and device possession are checked by the caller.
   ======================================== */

export async function claimCryptoKey({
  userId,
  deviceId,

  allowFallback = false,
  expectedKeys,

  model = CryptoDevice,
}) {
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const inventory = await loadInventory({
      userId,
      deviceId,
      model,
    });

    if (
      expectedKeys &&
      (inventory.device.signingKey !== expectedKeys.signingKey ||
        inventory.device.agreementKey !== expectedKeys.agreementKey)
    ) {
      throw new ApiError(409, 'CRYPTO_PEER_KEYS_CHANGED', 'The peer device keys have changed.');
    }
    const entries = structuredClone(inventory.entries);

    let selected = entries.find(
      (entry) => entry.kind === 'one-time' && entry.state === 'available',
    );

    if (!selected && allowFallback === true) {
      selected = getActiveFallback(entries);
    }

    if (!selected) {
      return null;
    }

    const signedKey = JSON.parse(selected.signedJson);

    const isFallback = selected.kind === 'fallback';

    if (isFallback) {
      selected.state = 'fallback-used';
    } else {
      selected.state = 'consumed';

      delete selected.signedJson;
    }

    const committed = await commitInventory({
      model,
      device: inventory.device,
      revision: inventory.revision,
      entries,
    });

    if (!committed) {
      continue;
    }

    return {
      keyId: selected.id,
      signedKey,
      fallback: isFallback,

      inventory: summarizeInventory(inventory.revision + 1, entries),
    };
  }

  throw inventoryBusy();
}

/* ========================================
   PREVENT REPLAY AND KEY REUSE
   ======================================== */

function findExistingEntry(entries, candidate) {
  const identity = getEntryIdentity(candidate);

  /*
   * Match BOTH the key type and the ID.
   *
   * A fallback key may legitimately have
   * the same protocol ID as a one-time key.
   */

  const existing = entries.find((entry) => getEntryIdentity(entry) === identity);

  if (existing) {
    if (existing.digest !== candidate.digest || existing.key !== candidate.key) {
      throw keyConflict();
    }

    /*
     * Identical upload retries must not
     * reactivate consumed or retired keys.
     */

    return existing;
  }

  /*
   * Actual public key material must never
   * be reused under a different identity,
   * including across key types.
   */

  if (entries.some((entry) => entry.key === candidate.key)) {
    throw keyConflict();
  }

  return null;
}

function ensureCapacity(entries) {
  if (
    entries.length > CRYPTO_KEY_LIMITS.lifetimeKeyRecords ||
    availableCount(entries) > CRYPTO_KEY_LIMITS.availableOneTimeKeys
  ) {
    throw inventoryFull();
  }
}

/* ========================================
   SIGNED KEY REPLENISHMENT
   ======================================== */

export async function replenishCryptoKeys({
  userId,
  deviceId,
  payload,
  expectedFallbackId,
  model = CryptoDevice,
}) {
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const inventory = await loadInventory({
      userId,
      deviceId,
      model,
    });

    const validated = validateKeyReplenishment({
      device: inventory.device,
      payload,
    });

    const entries = structuredClone(inventory.entries);

    let changed = false;

    /* Add fresh signed one-time keys. */

    for (const [id, signedKey] of Object.entries(validated.oneTimeKeys)) {
      const candidate = createEntry(id, signedKey, 'one-time');

      if (findExistingEntry(entries, candidate)) {
        continue;
      }

      entries.push(candidate);

      changed = true;
    }

    /* Rotate or initialize the fallback key. */

    for (const [id, signedKey] of Object.entries(validated.fallbackKeys)) {
      const candidate = createEntry(id, signedKey, 'fallback');

      if (findExistingEntry(entries, candidate)) {
        continue;
      }

      const current = getActiveFallback(entries);

      if (expectedFallbackId !== (current?.id ?? null)) {
        throw fallbackChanged();
      }

      if (current) {
        current.state = 'retired';

        delete current.signedJson;
      }

      entries.push(candidate);

      changed = true;
    }

    ensureCapacity(entries);

    if (!changed) {
      return summarizeInventory(inventory.revision, inventory.entries);
    }

    const committed = await commitInventory({
      model,
      device: inventory.device,
      revision: inventory.revision,
      entries,
    });

    if (!committed) {
      continue;
    }

    return summarizeInventory(inventory.revision + 1, entries);
  }

  throw inventoryBusy();
}
