import mongoose from 'mongoose';

export const CRYPTO_DEVICE_LIMIT = 5;

export const CRYPTO_KEY_LIMITS = Object.freeze({
  availableOneTimeKeys: 200,
  lifetimeKeyRecords: 4096,
});

const KEY_PATTERN = /^[A-Za-z0-9+/]{43}$/;

const cryptoDeviceSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      immutable: true,
    },

    deviceId: {
      type: String,
      required: true,
      immutable: true,
      match: /^[A-F0-9]{32}$/,
    },

    slot: {
      type: Number,
      required: true,
      immutable: true,
      min: 0,
      max: CRYPTO_DEVICE_LIMIT - 1,
      validate: Number.isInteger,
    },

    matrixUserId: {
      type: String,
      required: true,
      immutable: true,
      maxlength: 128,
    },

    signingKey: {
      type: String,
      required: true,
      immutable: true,
      match: KEY_PATTERN,
    },

    agreementKey: {
      type: String,
      required: true,
      immutable: true,
      match: KEY_PATTERN,
    },

    /* Original signed registration bundle. */

    deviceKeys: {
      type: mongoose.Schema.Types.Mixed,
      required: true,
      immutable: true,
      select: false,
    },

    oneTimeKeys: {
      type: mongoose.Schema.Types.Mixed,
      required: true,
      immutable: true,
      select: false,
    },

    fallbackKeys: {
      type: mongoose.Schema.Types.Mixed,
      required: true,
      immutable: true,
      select: false,
    },

    /*
     * Original registration count.
     * This is not the live available-key count.
     */

    oneTimeKeyCount: {
      type: Number,
      required: true,
      min: 1,
      max: CRYPTO_KEY_LIMITS.availableOneTimeKeys,
      validate: Number.isInteger,
    },

    bundleDigest: {
      type: String,
      required: true,
      immutable: true,
      select: false,
      match: /^[a-f0-9]{64}$/,
    },

    /* ======================================
       VERSIONED LIVE KEY INVENTORY
       ====================================== */

    inventoryRevision: {
      type: Number,
      min: 0,
      validate: Number.isSafeInteger,
      select: false,
    },

    keyInventory: {
      type: mongoose.Schema.Types.Mixed,
      select: false,
    },

    retiredAt: { type: Date },

    status: {
      type: String,
      enum: ['pending', 'retired'],
      default: 'pending',
      required: true,
    },
  },

  {
    collection: 'cryptoDevices',
    timestamps: true,
    strict: 'throw',
    strictQuery: 'throw',
    bufferCommands: false,
    autoCreate: false,
    autoIndex: false,
    minimize: false,
    versionKey: false,
  },
);

cryptoDeviceSchema.index(
  { userId: 1, deviceId: 1 },

  {
    unique: true,
    name: 'crypto_device_identity_unique',
  },
);

cryptoDeviceSchema.index(
  { userId: 1, slot: 1 },

  {
    unique: true,
    name: 'crypto_device_slot_unique',
  },
);

cryptoDeviceSchema.index(
  { userId: 1, signingKey: 1 },

  {
    unique: true,
    name: 'crypto_device_signing_key_unique',
  },
);

cryptoDeviceSchema.index(
  { userId: 1, agreementKey: 1 },

  {
    unique: true,
    name: 'crypto_device_agreement_key_unique',
  },
);

export function getCryptoDeviceModel(connection = mongoose.connection) {
  return connection.models.CryptoDevice ?? connection.model('CryptoDevice', cryptoDeviceSchema);
}

export function toPublicCryptoDevice(device) {
  return {
    deviceId: device.deviceId,

    matrixUserId: device.matrixUserId,

    keys: {
      ed25519: device.signingKey,
      curve25519: device.agreementKey,
    },

    status: device.status,

    oneTimeKeyCount: device.oneTimeKeyCount,

    createdAt: device.createdAt,
  };
}

export default getCryptoDeviceModel();
