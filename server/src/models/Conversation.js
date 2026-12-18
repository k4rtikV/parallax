import mongoose from 'mongoose';

const conversationSchema = new mongoose.Schema(
  {
    participantA: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      immutable: true,
    },
    participantB: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      immutable: true,
      validate: {
        validator(value) {
          return String(this.participantA) < String(value);
        },
        message: 'Participants must be distinct and ordered.',
      },
    },
  },
  {
    collection: 'conversations',
    timestamps: { createdAt: true, updatedAt: false },
    strict: 'throw',
    strictQuery: 'throw',
    bufferCommands: false,
    autoCreate: false,
    autoIndex: false,
    versionKey: false,
  },
);

conversationSchema.index(
  { participantA: 1, participantB: 1 },
  { unique: true, name: 'conversation_pair_unique' },
);
conversationSchema.index({ participantA: 1, _id: 1 }, { name: 'conversation_first_participant' });
conversationSchema.index({ participantB: 1, _id: 1 }, { name: 'conversation_second_participant' });

export function getConversationModel(connection = mongoose.connection) {
  return connection.models.Conversation ?? connection.model('Conversation', conversationSchema);
}

export default getConversationModel();
