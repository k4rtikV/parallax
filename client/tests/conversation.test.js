import test from 'node:test';
import assert from 'node:assert/strict';
import {
  openConversation,
  listConversations,
  getPeerDevices,
  fetchPendingInbox,
} from '../src/api/conversationApi.js';

const accountId = '0123456789abcdef01234567';
const peerId = '0123456789abcdef01234568';
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const conversation = {
  id: '1123456789abcdef01234567',
  peer: { id: peerId, username: '_peer' },
  createdAt: '2026-12-18T00:00:00.000Z',
};
const identity = { accountId, sessionId };

test('client validates session, conversation ownership and peer binding', async (t) => {
  let result = { sessionId, conversation };
  const mocked = t.mock.method(
    globalThis,
    'fetch',
    async () => new Response(JSON.stringify(result)),
  );
  assert.deepEqual(await openConversation({ ...identity, peerId }), conversation);
  assert.equal(mocked.mock.calls[0].arguments[0], '/api/conversations/open');
  assert.deepEqual(JSON.parse(mocked.mock.calls[0].arguments[1].body), { sessionId, peerId });
  result = { sessionId: 'wrong', conversation };
  await assert.rejects(() => openConversation({ ...identity, peerId }), {
    code: 'SESSION_CHANGED',
  });
  result = {
    sessionId,
    conversation: { ...conversation, peer: { id: accountId, username: '_self' } },
  };
  await assert.rejects(() => openConversation({ ...identity, peerId }), {
    code: 'INVALID_CONVERSATION_RESPONSE',
  });
  result = { sessionId, conversations: [conversation], nextCursor: null };
  assert.deepEqual(await listConversations(identity), {
    conversations: [conversation],
    nextCursor: null,
  });
  result = { sessionId, conversations: [conversation, conversation], nextCursor: null };
  await assert.rejects(() => listConversations(identity), {
    code: 'INVALID_CONVERSATION_RESPONSE',
  });
  result = { sessionId, conversation, devices: [] };
  assert.deepEqual(
    await getPeerDevices({ ...identity, conversationId: conversation.id, peerId }),
    [],
  );
  result = {
    sessionId,
    conversation,
    devices: [{ user_id: '@' + accountId + ':parallax.invalid', device_id: 'A'.repeat(32) }],
  };
  await assert.rejects(
    () => getPeerDevices({ ...identity, conversationId: conversation.id, peerId }),
    { code: 'INVALID_CONVERSATION_RESPONSE' },
  );
});

test('conversation request distinguishes retryable gateways, malformed success and rate limits', async (t) => {
  let response = new Response('gateway down', { status: 503 });
  t.mock.method(globalThis, 'fetch', async () => response);
  await assert.rejects(() => listConversations(identity), {
    code: 'REQUEST_FAILED',
    status: 503,
  });
  response = new Response('not json');
  await assert.rejects(() => listConversations(identity), {
    code: 'INVALID_CONVERSATION_RESPONSE',
  });
  response = new Response(JSON.stringify({ error: { code: 'CONVERSATION_RATE_LIMITED' } }), {
    status: 429,
    headers: { 'Retry-After': '900' },
  });
  await assert.rejects(() => listConversations(identity), {
    code: 'CONVERSATION_RATE_LIMITED',
    retryAfterMs: 900000,
  });
});

test('pending discovery validates session, distinct ordered conversations and advancing cursor', async (t) => {
  let result = { sessionId, conversations: [conversation], nextCursor: conversation.id };
  const mocked = t.mock.method(
    globalThis,
    'fetch',
    async () => new Response(JSON.stringify(result)),
  );
  const fields = {
    after: null,
    deviceId: 'A'.repeat(32),
    issuedAt: Date.now(),
    signature: 'A'.repeat(86),
  };
  const load = (after = null) => fetchPendingInbox({ ...identity, fields: { ...fields, after } });
  assert.deepEqual(await load(), { conversations: [conversation], nextCursor: conversation.id });
  assert.equal(mocked.mock.calls[0].arguments[0], '/api/conversations/pending-inbox');
  assert.deepEqual(JSON.parse(mocked.mock.calls[0].arguments[1].body), { sessionId, ...fields });
  await assert.rejects(load(conversation.id), { code: 'INVALID_CONVERSATION_RESPONSE' });
  result = { sessionId, conversations: [conversation, conversation], nextCursor: null };
  await assert.rejects(load(), { code: 'INVALID_CONVERSATION_RESPONSE' });
  result = { sessionId: 'wrong', conversations: [], nextCursor: null };
  await assert.rejects(load(), { code: 'SESSION_CHANGED' });
});
