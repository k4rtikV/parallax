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

  const ids = new Set();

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
      !DIGEST_PATTERN.test(entry.digest) ||
      ids.has(entry.id) ||
      keys.has(entry.key)
    ) {
      throw inventoryCorrupted();
    }

    ids.add(entry.id);

    keys.add(entry.key);

    const validState =
      entry.kind === 'one-time'
        ? ['available', 'consumed'].includes(entry.state)
        : entry.kind === 'fallback' &&
          ['fallback-ready', 'fallback-used', 'retired'].includes(entry.state);

    if (!validState) {
      throw inventoryCorrupted();
    }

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

        if (signedKey.key !== entry.key || signedKeyDigest(signedKey) !== entry.digest) {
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
     * Exactly one competing operation
     * can initialize the inventory.
     *
     * Never rebuild an initialized inventory
     * from the original registration bundle.
     */

    const result = await model.updateOne(
      {
        _id: device._id,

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

    /*
     * Reload the authoritative inventory.
     * Another operation may already have
     * consumed a key after initialization.
     */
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

  return summarizeInventory(
    inventory.revision,

    inventory.entries,
  );
}

/* ========================================
   INTERNAL ATOMIC KEY CLAIM

   NOT AN AUTHORIZED HTTP OPERATION.

   Do not expose this until device trust,
   caller-device authentication and
   conversation authorization are ready.
   ======================================== */

export async function claimCryptoKey({
  userId,

  deviceId,

  allowFallback = false,

  model = CryptoDevice,
}) {
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const inventory = await loadInventory({
      userId,
      deviceId,
      model,
    });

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
      /*
       * Keep a compact permanent record
       * of the consumed key.
       *
       * Never make it available again.
       */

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
      /*
       * A competing request won.
       * Reload and select another key.
       */

      continue;
    }

    return {
      keyId: selected.id,

      signedKey,

      fallback: isFallback,

      inventory: summarizeInventory(
        inventory.revision + 1,

        entries,
      ),
    };
  }

  throw inventoryBusy();
}

/* ========================================
   PREVENT REPLAY AND KEY REUSE
   ======================================== */

function findExistingEntry(entries, candidate) {
  const existing = entries.find((entry) => entry.id === candidate.id);

  if (existing) {
    if (
      existing.digest !== candidate.digest ||
      existing.key !== candidate.key ||
      existing.kind !== candidate.kind
    ) {
      throw keyConflict();
    }

    /*
     * An identical upload retry is harmless,
     * even after its key has been consumed
     * or its fallback key retired.
     */

    return existing;
  }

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

    /* Rotate the fallback key, if supplied. */

    for (const [id, signedKey] of Object.entries(validated.fallbackKeys)) {
      const candidate = createEntry(id, signedKey, 'fallback');

      if (findExistingEntry(entries, candidate)) {
        continue;
      }

      const current = getActiveFallback(entries);

      /*
       * A stale upload must not retire
       * a newer fallback key.
       *
       * Pass null explicitly if there
       * was no previous fallback key.
       */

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
      return summarizeInventory(
        inventory.revision,

        inventory.entries,
      );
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

    return summarizeInventory(
      inventory.revision + 1,

      entries,
    );
  }

  throw inventoryBusy();
}
