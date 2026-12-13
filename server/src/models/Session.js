import mongoose from 'mongoose';

const DAY = 24 * 60 * 60 * 1000;

export const SESSION_POLICY = Object.freeze({
  absoluteLifetimeMs: 30 * DAY,
  idleLifetimeMs: 7 * DAY,
  maxSessions: 5,
});

function removePrivateFields(_document, result) {
  delete result.tokenHash;
  delete result.__v;

  return result;
}

const sessionSchema = new mongoose.Schema(
  {
    sessionId: {
      type: String,
      required: true,
    },

    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },

    slot: {
      type: Number,
      required: true,
      min: 0,
      max: SESSION_POLICY.maxSessions - 1,
      validate: Number.isInteger,
    },

    tokenHash: {
      type: String,
      required: true,
      select: false,
      match: /^[a-f0-9]{64}$/,
    },

    createdAt: {
      type: Date,
      required: true,
    },

    lastActivityAt: {
      type: Date,
      required: true,
    },

    expiresAt: {
      type: Date,
      required: true,
    },

    absoluteExpiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    collection: 'sessions',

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

sessionSchema.index(
  { userId: 1, slot: 1 },
  {
    unique: true,
    name: 'sessions_user_slot_unique',
  },
);

sessionSchema.index(
  { sessionId: 1 },
  {
    unique: true,
    name: 'sessions_id_unique',
  },
);

sessionSchema.index(
  { tokenHash: 1 },
  {
    unique: true,
    name: 'sessions_token_unique',
  },
);

sessionSchema.index(
  { expiresAt: 1 },
  {
    expireAfterSeconds: 0,
    name: 'sessions_expiry_ttl',
  },
);

export function getSessionModel(connection = mongoose.connection) {
  return connection.models.Session ?? connection.model('Session', sessionSchema);
}

export default getSessionModel();
