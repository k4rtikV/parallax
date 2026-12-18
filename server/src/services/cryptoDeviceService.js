import CryptoDevice, { CRYPTO_DEVICE_LIMIT, toPublicCryptoDevice } from '../models/CryptoDevice.js';

import { canonicalJson, validateInitialKeyBundle } from '../security/matrixKeyValidation.js';

import { ApiError } from '../errors/ApiError.js';

function deviceConflict() {
  return new ApiError(
    409,
    'CRYPTO_DEVICE_CONFLICT',
    'This device already has a different cryptographic key bundle.',
  );
}

function duplicateKeys() {
  return new ApiError(
    409,
    'CRYPTO_KEYS_ALREADY_REGISTERED',
    'These identity keys belong to another registered device.',
  );
}

function deviceLimitReached() {
  return new ApiError(
    409,
    'CRYPTO_DEVICE_LIMIT_REACHED',
    'This account has reached its cryptographic device limit.',
  );
}

function registrationResult(device, created) {
  return {
    created,

    device: toPublicCryptoDevice(device),

    one_time_key_counts: {
      signed_curve25519: device.oneTimeKeyCount,
    },
  };
}

function confirmExistingBundle(device, bundle) {
  if (device.status === 'retired') {
    throw new ApiError(
      409,
      'CRYPTO_DEVICE_RETIRED',
      'This cryptographic device was permanently retired.',
    );
  }

  if (device.bundleDigest !== bundle.bundleDigest) {
    throw deviceConflict();
  }

  return registrationResult(device, false);
}

async function findExistingDevice(userId, deviceId, model) {
  return model
    .findOne({
      userId,
      deviceId,
    })
    .select('+bundleDigest');
}

/* ========================================
   INITIAL DEVICE REGISTRATION
   ======================================== */

export async function registerCryptoDevice({
  userId,

  deviceId,

  payload,

  model = CryptoDevice,
}) {
  const accountId = String(userId);

  const bundle = validateInitialKeyBundle({
    accountId,
    deviceId,
    payload,
  });

  const existing = await findExistingDevice(accountId, deviceId, model);

  if (existing) {
    return confirmExistingBundle(existing, bundle);
  }

  /*
   * Preserve signed Matrix JSON without
   * interpreting protocol property names
   * as MongoDB document field names.
   */

  const storedBundle = {
    ...bundle,

    deviceKeys: canonicalJson(bundle.deviceKeys),

    oneTimeKeys: canonicalJson(bundle.oneTimeKeys),

    fallbackKeys: canonicalJson(bundle.fallbackKeys),
  };

  /* Atomic capacity enforcement. */

  for (let slot = 0; slot < CRYPTO_DEVICE_LIMIT; slot += 1) {
    try {
      const device = await model.create({
        userId: accountId,

        deviceId,

        slot,

        ...storedBundle,

        status: 'pending',
      });

      return registrationResult(device, true);
    } catch (error) {
      if (error.code !== 11000) {
        throw error;
      }

      const concurrent = await findExistingDevice(accountId, deviceId, model);

      if (concurrent) {
        return confirmExistingBundle(concurrent, bundle);
      }

      const reusedKeys = await model.exists({
        userId: accountId,

        $or: [
          {
            signingKey: bundle.signingKey,
          },

          {
            agreementKey: bundle.agreementKey,
          },
        ],
      });

      if (reusedKeys) {
        throw duplicateKeys();
      }
    }
  }

  throw deviceLimitReached();
}

/* ========================================
   ACCOUNT-OWNED DEVICE LIST
   ======================================== */

export async function listCryptoDevices(userId, model = CryptoDevice) {
  const devices = await model
    .find({
      userId,
    })
    .sort({
      createdAt: 1,
    })
    .limit(CRYPTO_DEVICE_LIMIT);

  return devices.map(toPublicCryptoDevice);
}

export async function retireCryptoDevice({ userId, deviceId, model = CryptoDevice }) {
  const updated = await model.findOneAndUpdate(
    { userId, deviceId, status: 'pending' },
    { $set: { status: 'retired', retiredAt: new Date() } },
    { returnDocument: 'after', runValidators: true },
  );
  if (updated?.status === 'retired') return updated.deviceId;

  // Retry after a lost response is idempotent. The tombstone remains permanently.
  const existing = await model.findOne({ userId, deviceId, status: 'retired' });
  if (existing) return existing.deviceId;

  throw new ApiError(404, 'CRYPTO_DEVICE_NOT_FOUND', 'The cryptographic device was not found.');
}
