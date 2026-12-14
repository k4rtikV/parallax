import mongoose from 'mongoose';

export const CRYPTO_DEVICE_LIMIT = 5;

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

    oneTimeKeyCount: {
      type: Number,
      required: true,
      min: 1,
      max: 200,
      validate: Number.isInteger,
    },

    bundleDigest: {
      type: String,
      required: true,
      immutable: true,
      select: false,
      match: /^[a-f0-9]{64}$/,
    },

    status: {
      type: String,
      enum: ['pending'],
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
