import mongoose from 'mongoose';
import {
  DEVICE_ID,
  MESSAGE_ID,
  MESSAGE_MAX_TARGETS,
  MESSAGE_MAX_CIPHERTEXT,
  PUBLIC_KEY,
  SIGNATURE,
} from '@parallax/shared';

const targetSchema = new mongoose.Schema(
  {
    deviceId: { type: String, required: true, match: DEVICE_ID, immutable: true },
    signingKey: { type: String, required: true, match: PUBLIC_KEY, immutable: true },
    agreementKey: { type: String, required: true, match: PUBLIC_KEY, immutable: true },
    ciphertext: {
      type: String,
      required: true,
      maxlength: MESSAGE_MAX_CIPHERTEXT,
      immutable: true,
    },
    signature: { type: String, required: true, match: SIGNATURE, immutable: true },
    receivedAt: { type: Date, default: null },
  },
  { _id: false, strict: 'throw' },
);

const schema = new mongoose.Schema(
  {
    conversationId: { type: mongoose.Schema.Types.ObjectId, required: true, immutable: true },
    senderAccountId: { type: mongoose.Schema.Types.ObjectId, required: true, immutable: true },
    senderDeviceId: { type: String, required: true, match: DEVICE_ID, immutable: true },
    recipientAccountId: { type: mongoose.Schema.Types.ObjectId, required: true, immutable: true },
    messageId: { type: String, required: true, match: MESSAGE_ID, immutable: true },
    targets: {
      type: [targetSchema],
      required: true,
      validate: (value) =>
        value.length >= 1 &&
        value.length <= MESSAGE_MAX_TARGETS &&
        new Set(value.map((x) => x.deviceId)).size === value.length,
    },
    digest: { type: String, required: true, match: /^[a-f0-9]{64}$/, immutable: true },
  },
  {
    collection: 'encryptedMessages',
    timestamps: { createdAt: true, updatedAt: false },
    strict: 'throw',
    strictQuery: 'throw',
    bufferCommands: false,
    autoCreate: false,
    autoIndex: false,
    versionKey: false,
  },
);
schema.index(
  { conversationId: 1, senderAccountId: 1, senderDeviceId: 1, messageId: 1 },
  { unique: true, name: 'encrypted_message_identity' },
);
schema.index(
  { conversationId: 1, recipientAccountId: 1, 'targets.deviceId': 1, _id: 1 },
  { name: 'encrypted_message_inbox' },
);

schema.index(
  { recipientAccountId: 1, 'targets.deviceId': 1, 'targets.receivedAt': 1, conversationId: 1 },
  { name: 'encrypted_message_pending_conversations' },
);

export function getEncryptedMessageModel(connection = mongoose.connection) {
  return connection.models.EncryptedMessage ?? connection.model('EncryptedMessage', schema);
}
export default getEncryptedMessageModel();
