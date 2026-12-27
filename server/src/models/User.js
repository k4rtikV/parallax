import mongoose from 'mongoose';

import { usernameSchema } from '@parallax/shared';
import { validDeviceTrust } from '../security/deviceTrustPolicy.js';

import {
  canonicalizeUsername,
  isCanonicalRegistrableUsername,
} from '../security/usernamePolicy.js';

export const USER_STATUS = Object.freeze({
  ACTIVE: 'active',
  DISABLED: 'disabled',
});

/*
 * Basic encoded Argon2id format guard.
 *
 * This is not a cryptographic verification.
 * The password service will generate and verify
 * actual hashes in P3.2.
 */

const ARGON2ID_PATTERN =
  /^\$argon2id\$v=19\$m=[1-9]\d*,t=[1-9]\d*,p=[1-9]\d*\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/;

function normalizeUsernameField(value) {
  const result = usernameSchema.safeParse(value);

  /*
   * Validate the original input before lowercasing.
   * Invalid characters must not become valid through
   * Unicode case conversion.
   */

  return result.success ? canonicalizeUsername(result.data) : value;
}

function removePrivateFields(_document, result) {
  delete result.passwordHash;
  delete result.deviceTrust;
  delete result.__v;

  return result;
}

/* ========================================
   USER SCHEMA
   ======================================== */

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,

      required: true,

      immutable: true,

      set: normalizeUsernameField,

      validate: {
        validator: isCanonicalRegistrableUsername,

        message: 'Username is invalid or reserved.',
      },
    },

    passwordHash: {
      type: String,

      required: true,

      select: false,

      maxlength: 512,

      validate: {
        validator(value) {
          return typeof value === 'string' && ARGON2ID_PATTERN.test(value);
        },

        message: 'Invalid password hash format.',
      },
    },

    // Explicitly initialized only for accounts created through the new signup flow.
    deviceTrust: {
      type: mongoose.Schema.Types.Mixed,
      select: false,
      validate: { validator: validDeviceTrust, message: 'Invalid device trust ledger.' },
    },

    status: {
      type: String,

      enum: Object.values(USER_STATUS),

      default: USER_STATUS.ACTIVE,

      required: true,
    },
  },

  {
    collection: 'users',

    timestamps: true,

    strict: 'throw',

    strictQuery: 'throw',

    bufferCommands: false,

    autoCreate: false,

    autoIndex: false,

    toJSON: {
      transform: removePrivateFields,
    },

    toObject: {
      transform: removePrivateFields,
    },
  },
);

/* ========================================
   DATABASE INDEXES
   ======================================== */

userSchema.index(
  {
    username: 1,
  },

  {
    unique: true,

    name: 'users_username_unique',
  },
);

/* ========================================
   MODEL INITIALIZATION
   ======================================== */

export function getUserModel(connection = mongoose.connection) {
  return connection.models.User ?? connection.model('User', userSchema);
}

const User = getUserModel();

/* ========================================
   PUBLIC ACCOUNT REPRESENTATION
   ======================================== */

export function toPublicUser(user) {
  return {
    id: String(user._id),

    username: user.username,

    createdAt: user.createdAt,
  };
}

export default User;
