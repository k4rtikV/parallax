import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { PENDING_SCAN_BATCH, pendingInboxSignatureMessage } from '@parallax/shared';
import { createPendingInbox } from '../src/services/pendingInbox.js';

const accountId = 'a'.repeat(24);
const deviceId = 'A'.repeat(32);
const sessionId = crypto.randomUUID();
const first = '1'.repeat(24);
const second = '2'.repeat(24);
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const signingKey = publicKey
  .export({ type: 'spki', format: 'der' })
  .subarray(-32)
  .toString('base64')
  .replace(/=+$/, '');
const agreementKey = Buffer.alloc(32, 4).toString('base64').replace(/=+$/, '');

function proof(after = null, session = sessionId, issuedAt = Date.now()) {
  const signature = sign(
    null,
    Buffer.from(
      pendingInboxSignatureMessage({
        accountId,
        sessionId: session,
        deviceId,
        issuedAt,
        after,
      }),
    ),
    privateKey,
  )
    .toString('base64')
    .replace(/=+$/, '');
  return { deviceId, issuedAt, after, signature };
}

function fixture(records, registered = true) {
  const calls = [];
  const pending = createPendingInbox({
    deviceModel: {
      findOne(filter) {
        assert.deepEqual(filter, { userId: accountId, deviceId, status: 'pending' });
        return {
          select() {
            return this;
          },
          async lean() {
            return registered ? { signingKey, agreementKey } : null;
          },
        };
      },
    },
    messageModel: {
      find(filter) {
        calls.push(filter);
        return {
          select(value) {
            assert.equal(value, 'conversationId');
            return this;
          },
          sort(value) {
            assert.deepEqual(value, { conversationId: 1 });
            return this;
          },
          limit(value) {
            assert.equal(value, PENDING_SCAN_BATCH + 1);
            return this;
          },
          async lean() {
            return records
              .filter(
                (record) =>
                  !filter.conversationId || record.conversationId > filter.conversationId.$gt,
              )
              .slice(0, PENDING_SCAN_BATCH + 1);
          },
        };
      },
    },
    async resolveOwned({ accountId: owner, ids }) {
      assert.equal(owner, accountId);
      return ids.map((id) => ({ id }));
    },
  });
  return {
    calls,
    pending: (body, session = sessionId) => pending({ accountId, sessionId: session, body }),
  };
}

test('device proof scopes the pending search to recipient, exact target keys and unacknowledged envelopes', async () => {
  const f = fixture([
    { conversationId: first },
    { conversationId: first },
    { conversationId: second },
  ]);
  const result = await f.pending(proof());
  assert.deepEqual(result, { conversations: [{ id: first }, { id: second }], nextCursor: null });
  assert.deepEqual(f.calls[0], {
    recipientAccountId: accountId,
    targets: { $elemMatch: { deviceId, signingKey, agreementKey, receivedAt: null } },
  });
});

test('bounded cursor skips duplicate envelopes from one conversation and reaches later conversations', async () => {
  const f = fixture([
    ...Array.from({ length: PENDING_SCAN_BATCH + 4 }, () => ({ conversationId: first })),
    { conversationId: second },
  ]);
  const page = await f.pending(proof());
  assert.deepEqual(page, { conversations: [{ id: first }], nextCursor: first });
  assert.deepEqual(await f.pending(proof(first)), {
    conversations: [{ id: second }],
    nextCursor: null,
  });
  assert.deepEqual(f.calls[1].conversationId, { $gt: first });
});

test('forged, changed-session, modified-cursor and expired requests do not query messages', async () => {
  const f = fixture([]);
  await assert.rejects(f.pending({ ...proof(), signature: 'A'.repeat(86) }), { status: 403 });
  await assert.rejects(f.pending(proof(), crypto.randomUUID()), { status: 403 });
  await assert.rejects(f.pending({ ...proof(), after: first }), { status: 403 });
  await assert.rejects(f.pending(proof(null, sessionId, Date.now() - 121000)), { status: 400 });
  assert.equal(f.calls.length, 0);
});

test('unregistered devices cannot discover pending conversations', async () => {
  const f = fixture([], false);
  await assert.rejects(f.pending(proof()), { status: 404 });
  assert.equal(f.calls.length, 0);
});
