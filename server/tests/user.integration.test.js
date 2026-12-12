import test from 'node:test';
import assert from 'node:assert/strict';

import { randomUUID } from 'node:crypto';

import mongoose from 'mongoose';

import { getUserModel, toPublicUser } from '../src/models/User.js';

const TEST_HASH = '$argon2id$v=19$m=65536,t=3,p=1$' + `${'A'.repeat(22)}$${'B'.repeat(43)}`;

test(
  'MongoDB enforces user persistence and uniqueness',

  { timeout: 60000 },

  async () => {
    const uri = process.env.MONGODB_URI;

    assert.ok(uri, 'MONGODB_URI is required for integration testing.');

    assert.equal(
      process.env.NODE_ENV,
      'development',
      'Database tests require the development environment.',
    );

    /*
     * Always generate an isolated database name.
     * Never use MONGODB_DB_NAME for this test.
     */

    const testDatabaseName = `parallax_test_${randomUUID().replaceAll('-', '').slice(0, 24)}`;

    const connection = mongoose.createConnection();

    try {
      await connection.openUri(uri, {
        dbName: testDatabaseName,

        maxPoolSize: 2,

        minPoolSize: 0,

        serverSelectionTimeoutMS: 10000,

        autoCreate: false,

        autoIndex: false,
      });

      assert.equal(connection.name, testDatabaseName);

      const User = getUserModel(connection);

      await User.createIndexes();

      /* Verify the actual database index. */

      const indexes = await User.collection.indexes();

      const usernameIndex = indexes.find((index) => index.name === 'users_username_unique');

      assert.ok(usernameIndex);

      assert.equal(usernameIndex.unique, true);

      assert.equal(usernameIndex.key.username, 1);

      /* Attempt concurrent duplicate registrations. */

      const results = await Promise.allSettled([
        User.create({
          username: '_actvt',

          passwordHash: TEST_HASH,
        }),

        User.create({
          username: '_ACTVT',

          passwordHash: TEST_HASH,
        }),
      ]);

      const successful = results.filter((result) => result.status === 'fulfilled');

      const rejected = results.filter((result) => result.status === 'rejected');

      assert.equal(successful.length, 1);

      assert.equal(rejected.length, 1);

      assert.equal(rejected[0].reason.code, 11000);

      /* Confirm only one canonical account exists. */

      const count = await User.countDocuments({
        username: '_actvt',
      });

      assert.equal(count, 1);

      /* Verify persisted data and default projection. */

      const user = await User.findOne({
        username: '_actvt',
      });

      assert.ok(user);

      assert.equal(user.username, '_actvt');

      assert.equal(user.status, 'active');

      assert.ok(user.createdAt instanceof Date);

      assert.ok(user.updatedAt instanceof Date);

      assert.equal(user.passwordHash, undefined);

      /* Explicit authentication-service projection. */

      const authenticationUser = await User.findOne({
        username: '_actvt',
      }).select('+passwordHash');

      assert.ok(authenticationUser);

      assert.equal(authenticationUser.passwordHash, TEST_HASH);

      /* Hash must remain excluded from API data. */

      const publicUser = toPublicUser(authenticationUser);

      assert.equal(publicUser.username, '_actvt');

      assert.equal(Object.hasOwn(publicUser, 'passwordHash'), false);

      assert.equal(Object.hasOwn(authenticationUser.toJSON(), 'passwordHash'), false);
    } finally {
      try {
        /*
         * Remove only the randomly generated
         * database belonging to this test run.
         */

        if (
          connection.readyState === 1 &&
          connection.name === testDatabaseName &&
          testDatabaseName.startsWith('parallax_test_')
        ) {
          await connection.db.collection('users').drop();
        }
      } finally {
        await connection.close();
      }
    }
  },
);
