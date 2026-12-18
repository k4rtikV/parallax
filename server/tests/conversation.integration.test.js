import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';

import { getUserModel } from '../src/models/User.js';
import { getConversationModel } from '../src/models/Conversation.js';
import {
  openDirectConversation,
  listDirectConversations,
} from '../src/services/conversationService.js';
import { hashPassword } from '../src/security/passwordService.js';

test(
  'MongoDB unique pair index prevents concurrent duplicate conversations',
  { timeout: 90000 },
  async (t) => {
    assert.ok(process.env.MONGODB_URI);
    const databaseName = 'parallax_test_' + randomUUID().replaceAll('-', '').slice(0, 24);
    const connection = mongoose.createConnection();

    t.after(async () => {
      try {
        if (
          connection.readyState === 1 &&
          connection.name === databaseName &&
          /^parallax_test_[a-f0-9]{24}$/.test(databaseName)
        ) {
          for (const name of ['conversations', 'users']) {
            try {
              await connection.db.collection(name).drop();
            } catch (error) {
              if (error.code !== 26) throw error;
            }
          }
        }
      } finally {
        await connection.close();
      }
    });

    await connection.openUri(process.env.MONGODB_URI, {
      dbName: databaseName,
      maxPoolSize: 4,
      serverSelectionTimeoutMS: 10000,
      autoCreate: false,
      autoIndex: false,
    });

    const userModel = getUserModel(connection);
    const conversationModel = getConversationModel(connection);
    await userModel.createIndexes();
    await conversationModel.createIndexes();
    const passwordHash = await hashPassword('parallax-integration-only-password');
    const users = await userModel.create(
      ['_testalpha', '_testbeta', '_testgamma'].map((username) => ({ username, passwordHash })),
    );
    const [a, b, c] = users.map((user) => String(user._id));
    const models = { userModel, conversationModel };

    const opened = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        openDirectConversation({
          accountId: i % 2 === 0 ? a : b,
          peerId: i % 2 === 0 ? b : a,
          ...models,
        }),
      ),
    );

    assert.equal(new Set(opened.map((value) => value.id)).size, 1);
    assert.equal(await conversationModel.countDocuments(), 1);

    for (const [accountId, peerId] of [
      [a, b],
      [b, a],
    ]) {
      const page = await listDirectConversations({ accountId, after: null, ...models });
      assert.equal(page.conversations.length, 1);
      assert.equal(page.conversations[0].id, opened[0].id);
      assert.equal(page.conversations[0].peer.id, peerId);
    }
    assert.deepEqual(await listDirectConversations({ accountId: c, after: null, ...models }), {
      conversations: [],
      nextCursor: null,
    });
  },
);
