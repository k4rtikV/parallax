import mongoose from 'mongoose';

const authThrottleSchema = new mongoose.Schema(
  {
    _id: {
      type: String,
      required: true,
      match: /^[a-f0-9]{64}$/,
    },

    count: {
      type: Number,
      required: true,
      min: 0,
    },

    expiresAt: {
      type: Date,
      required: true,
    },
  },

  {
    collection: 'authThrottle',

    strict: 'throw',
    strictQuery: 'throw',

    bufferCommands: false,
    autoCreate: false,
    autoIndex: false,

    versionKey: false,
  },
);

authThrottleSchema.index(
  { expiresAt: 1 },

  {
    expireAfterSeconds: 0,
    name: 'auth_throttle_expiry_ttl',
  },
);

export function getAuthThrottleModel(connection = mongoose.connection) {
  return connection.models.AuthThrottle ?? connection.model('AuthThrottle', authThrottleSchema);
}

export default getAuthThrottleModel();
