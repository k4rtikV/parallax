import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { once } from 'node:events';
import { generateKeyPairSync } from 'node:crypto';
import {
  deviceMigrationSignatureMessage,
  deviceTrustBinding,
  deviceTrustSignatureMessage,
  pendingInboxSignatureMessage,
  PENDING_SCAN_BATCH,
} from '@parallax/shared';
import { createOfflineDeviceMigration } from '../src/services/deviceMigrationService.js';
import { createDeviceTrustService, trustFingerprint } from '../src/services/deviceTrustService.js';
import { createDeviceAuthorization } from '../src/services/deviceAuthorization.js';
import { createCryptoMaintenanceRouter } from '../src/routes/cryptoMaintenanceRoutes.js';
import { createPendingInbox } from '../src/services/pendingInbox.js';
import { buildMaintenanceMessage } from '../src/security/deviceProof.js';
import { apiErrorHandler } from '../src/errors/ApiError.js';
import { DEVELOPMENT_ORIGIN } from '../src/middleware/authSecurity.js';
import {
  accountId,
  sessionId,
  username,
  database,
  rawKey,
  signedDevice,
  createFixture,
} from './helpers/deviceCutoverFixture.js';

test('cutover lifecycle: legacy proof-only unlock, explicit migration, signed enrollment, maintenance, and retirement', async (t) => {
  const f = createFixture();
  const root = signedDevice(accountId, 1),
    secondary = signedDevice(accountId, 2),
    old = signedDevice(accountId, 0);
  old.record.status = 'retired';
  f.devices.push(old.record, root.record, secondary.record);
  const authorization = createDeviceAuthorization({ ...f, enabled: true });
  const trust = createDeviceTrustService({ ...f, runRetirementTransaction: f.runTransaction });
  const app = express();
  app.use(
    '/api/crypto',
    createCryptoMaintenanceRouter({
      deviceModel: f.deviceModel,
      authorization,
      requireAuth: (req, _res, next) => {
        req.auth = { userId: accountId, sessionId };
        next();
      },
    }),
  );
  app.use(apiErrorHandler);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  async function post(device, action, body) {
    const response = await fetch(
      'http://127.0.0.1:' +
        server.address().port +
        '/api/crypto/devices/' +
        device.record.deviceId +
        '/inventory/' +
        action,
      {
        method: 'POST',
        headers: { Origin: DEVELOPMENT_ORIGIN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId, ...body }),
      },
    );
    return { status: response.status, data: await response.json() };
  }
  async function challenge(device) {
    const res = await post(device, 'challenge', {});
    assert.equal(res.status, 200);
    return res.data;
  }
  function uploadProof(device, challenge, payload) {
    const upload = JSON.stringify(payload);
    return {
      nonce: challenge.nonce,
      upload,
      signature: device.signature(
        buildMaintenanceMessage({
          accountId,
          deviceId: device.record.deviceId,
          sessionId,
          nonce: challenge.nonce,
          fallbackId: challenge.inventory.fallbackKeyId,
          upload,
        }),
      ),
    };
  }
  const payload = {
    one_time_keys: {
      'signed_curve25519:next': secondary.signed({ key: rawKey(generateKeyPairSync('x25519')) }),
    },
  };
  let ch = await challenge(secondary);
  assert.equal(ch.enforced, true);
  assert.equal(ch.publicationAllowed, false);
  assert.equal(
    (await post(secondary, 'maintenance', uploadProof(secondary, ch, null))).status,
    200,
  );
  assert.equal(secondary.record.inventoryRevision, 0);
  ch = await challenge(secondary);
  assert.equal(
    (await post(secondary, 'maintenance', uploadProof(secondary, ch, payload))).data.error.code,
    'CRYPTO_DEVICE_UNAUTHORIZED',
  );
  assert.equal(secondary.record.inventoryRevision, 0);

  const migration = createOfflineDeviceMigration({ ...f, database });
  const prepared = await migration.prepare({
    username,
    deviceId: root.record.deviceId,
    fingerprint: trustFingerprint(accountId, root.record),
  });
  await migration.apply({
    signature: root.signature(deviceMigrationSignatureMessage(prepared)),
    confirmation: 'MIGRATE ' + database + '/' + username,
  });
  assert.equal((await challenge(root)).publicationAllowed, true);
  assert.equal((await challenge(secondary)).publicationAllowed, false);
  async function act(actor, target, action) {
    const body = {
      action,
      deviceId: actor.record.deviceId,
      targetDeviceId: target.record.deviceId,
      fingerprint: trustFingerprint(accountId, target.record),
    };
    const args = { accountId, sessionId, body };
    const { nonce, revision } = await trust.challenge(args);
    return trust.commit({
      ...args,
      body: {
        ...body,
        nonce,
        signature: actor.signature(
          deviceTrustSignatureMessage({
            accountId,
            deviceId: actor.record.deviceId,
            sessionId,
            nonce,
            fallbackId: deviceTrustBinding({ ...body, revision }),
          }),
        ),
      },
    });
  }
  await act(secondary, secondary, 'request');
  assert.equal((await challenge(secondary)).publicationAllowed, false);
  await act(root, secondary, 'approve');
  ch = await challenge(secondary);
  assert.equal(ch.publicationAllowed, true);
  const accepted = await post(secondary, 'maintenance', uploadProof(secondary, ch, payload));
  assert.equal(accepted.status, 200);
  assert.equal(accepted.data.inventory.availableOneTimeKeys, 1);
  assert.equal(secondary.record.inventoryRevision, 1);
  const stale = await challenge(secondary);
  await act(root, secondary, 'retire');
  assert.equal(
    (await post(secondary, 'maintenance', uploadProof(secondary, stale, payload))).status,
    404,
  );
  assert.equal((await post(secondary, 'challenge', {})).status, 404);
  assert.equal(secondary.record.inventoryRevision, 1);
  assert.equal(old.record.status, 'retired');
  assert.deepEqual((await trust.state({ accountId })).authorized, [root.record.deviceId]);
});

test('enforced pending inbox rejects unauthorized recipient and advances raw cursor past withheld sender page', async () => {
  const f = createFixture();
  const recipient = signedDevice(),
    sender = signedDevice('b'.repeat(24)),
    other = signedDevice('c'.repeat(24));
  f.devices.push(recipient.record, sender.record, other.record);
  const ledger = (record) => ({
    version: 1,
    revision: 1,
    rootDeviceId: record.deviceId,
    authorized: [record.deviceId],
    requested: [],
  });
  f.users.push(
    { _id: sender.record.userId, status: 'active' },
    { _id: other.record.userId, status: 'active', deviceTrust: ledger(other.record) },
  );
  const authorization = createDeviceAuthorization({ ...f, enabled: true });
  const first = '1'.repeat(24),
    second = '2'.repeat(24);
  let queries = 0;
  const rows = [
    ...Array.from({ length: PENDING_SCAN_BATCH }, () => ({
      conversationId: first,
      senderAccountId: sender.record.userId,
      senderDeviceId: sender.record.deviceId,
    })),
    {
      conversationId: second,
      senderAccountId: other.record.userId,
      senderDeviceId: other.record.deviceId,
    },
  ];
  const pending = createPendingInbox({
    ...f,
    authorization,
    messageModel: {
      find(filter) {
        queries++;
        return {
          select() {
            return this;
          },
          sort() {
            return this;
          },
          limit() {
            return this;
          },
          async lean() {
            return rows
              .filter((r) => !filter.conversationId || r.conversationId > filter.conversationId.$gt)
              .slice(0, PENDING_SCAN_BATCH + 1);
          },
        };
      },
    },
    resolveOwned: async ({ ids }) => ids.map((id) => ({ id })),
  });
  function read(after = null) {
    const issuedAt = Date.now(),
      deviceId = recipient.record.deviceId;
    return pending({
      accountId,
      sessionId,
      body: {
        deviceId,
        issuedAt,
        after,
        signature: recipient.signature(
          pendingInboxSignatureMessage({ accountId, deviceId, sessionId, issuedAt, after }),
        ),
      },
    });
  }
  await assert.rejects(read(), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  assert.equal(queries, 0);
  f.users[0].deviceTrust = ledger(recipient.record);
  assert.deepEqual(await read(), { conversations: [], nextCursor: first });
  assert.deepEqual(await read(first), { conversations: [{ id: second }], nextCursor: null });
  other.record.status = 'retired';
  assert.deepEqual(await read(first), { conversations: [], nextCursor: null });
});
