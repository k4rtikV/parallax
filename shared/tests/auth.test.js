import test from 'node:test';
import assert from 'node:assert/strict';

import { usernameSchema, loginSchema, signupSchema, normalizeUsername } from '../src/index.js';

test('accepts valid usernames', () => {
  const usernames = [
    '_parallax',
    '_Kartik',
    '_user123',
    '_user.name',
    '_abc',
    `_${'a'.repeat(24)}`,
  ];

  for (const username of usernames) {
    assert.equal(usernameSchema.safeParse(username).success, true);
  }
});

test('rejects invalid username lengths and characters', () => {
  const usernames = [
    '',
    '_',
    '_ab',
    `_${'a'.repeat(25)}`,
    '_user name',
    '_user@name',
    '_user/name',
    '_user-name',
  ];

  for (const username of usernames) {
    assert.equal(usernameSchema.safeParse(username).success, false);
  }
});

test('requires exactly one leading underscore', () => {
  const usernames = ['parallax', '__parallax', '___parallax'];

  for (const username of usernames) {
    assert.equal(usernameSchema.safeParse(username).success, false);
  }
});

test('rejects all additional underscores', () => {
  const usernames = ['_user_name', '_parallax_', '_user__name'];

  for (const username of usernames) {
    assert.equal(usernameSchema.safeParse(username).success, false);
  }
});

test('normalizes usernames for case-insensitive lookup', () => {
  assert.equal(normalizeUsername('  _Parallax  '), '_parallax');
});

test('accepts valid login credentials', () => {
  const result = loginSchema.safeParse({
    username: '_parallax',
    password: 'existing-password',
  });

  assert.equal(result.success, true);
});

test('login does not enforce the signup password minimum', () => {
  const result = loginSchema.safeParse({
    username: '_parallax',
    password: 'old-password',
  });

  assert.equal(result.success, true);
});

test('rejects empty login passwords', () => {
  const result = loginSchema.safeParse({
    username: '_parallax',
    password: '',
  });

  assert.equal(result.success, false);
});

test('rejects signup passwords shorter than 15 characters', () => {
  const result = signupSchema.safeParse({
    username: '_parallax',
    password: 'a'.repeat(14),
  });

  assert.equal(result.success, false);
});

test('accepts password length boundaries', () => {
  for (const length of [15, 128]) {
    const result = signupSchema.safeParse({
      username: '_parallax',
      password: 'a'.repeat(length),
    });

    assert.equal(result.success, true);
  }
});

test('rejects passwords exceeding 128 characters', () => {
  for (const schema of [loginSchema, signupSchema]) {
    const result = schema.safeParse({
      username: '_parallax',
      password: 'a'.repeat(129),
    });

    assert.equal(result.success, false);
  }
});

test('preserves spaces in passwords', () => {
  const password = '  my private passphrase  ';

  const result = signupSchema.parse({
    username: '_parallax',
    password,
  });

  assert.equal(result.password, password);
});

test('counts Unicode password characters correctly', () => {
  const result = signupSchema.safeParse({
    username: '_parallax',
    password: '🔒'.repeat(128),
  });

  assert.equal(result.success, true);
});

test('rejects unexpected request properties', () => {
  const result = signupSchema.safeParse({
    username: '_parallax',
    password: 'a-valid-passphrase',
    role: 'admin',
  });

  assert.equal(result.success, false);
});

test('rejects incorrectly typed credentials', () => {
  const result = loginSchema.safeParse({
    username: 12345,
    password: null,
  });

  assert.equal(result.success, false);
});

test('both authentication schemas enforce the username prefix', () => {
  for (const schema of [loginSchema, signupSchema]) {
    for (const username of ['parallax', '__parallax', '_para_llax']) {
      const result = schema.safeParse({
        username,
        password: 'a-valid-passphrase',
      });

      assert.equal(result.success, false);
    }
  }
});
