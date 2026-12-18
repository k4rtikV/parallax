import test from 'node:test';
import assert from 'node:assert/strict';
import { findUserByUsername } from '../src/api/authApi.js';

const SESSION = '01234567-1234-4123-8123-0123456789ab';
const USER = { id: '0123456789abcdef01234567', username: '_peer' };

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status });
}

test('client sends canonical exact lookup under current session', async (t) => {
  const mock = t.mock.method(globalThis, 'fetch', async () =>
    json({ user: { ...USER, extra: 'ignored' }, sessionId: SESSION }),
  );
  assert.deepEqual(await findUserByUsername('_PEER', SESSION), USER);
  const [url, options] = mock.mock.calls[0].arguments;
  assert.equal(url, '/api/auth/discover');
  assert.equal(options.credentials, 'same-origin');
  assert.equal(options.method, 'POST');
  assert.deepEqual(JSON.parse(options.body), { username: '_peer', sessionId: SESSION });
});

test('client separates missing users, stale sessions, malformed responses and rate limits', async (t) => {
  let response;
  t.mock.method(globalThis, 'fetch', async () => response);
  response = json({ user: null, sessionId: SESSION });
  assert.equal(await findUserByUsername('_peer', SESSION), null);
  response = json({ user: USER, sessionId: 'wrong' });
  await assert.rejects(() => findUserByUsername('_peer', SESSION), { code: 'SESSION_CHANGED' });
  response = json({ user: { ...USER, username: '_another' }, sessionId: SESSION });
  await assert.rejects(() => findUserByUsername('_peer', SESSION), {
    code: 'INVALID_DISCOVERY_RESPONSE',
  });
  response = json({ error: { code: 'DISCOVERY_RATE_LIMITED' } }, 429);
  await assert.rejects(() => findUserByUsername('_peer', SESSION), {
    code: 'DISCOVERY_RATE_LIMITED',
  });
  await assert.rejects(() => findUserByUsername('_p', SESSION), {
    code: 'INVALID_DISCOVERY_REQUEST',
  });
});
