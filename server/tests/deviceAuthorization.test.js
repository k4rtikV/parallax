import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDeviceAuthorization,
  enforcementEnabled,
} from '../src/services/deviceAuthorization.js';
import { initialDeviceTrust } from '../src/security/deviceTrustPolicy.js';

const a = 'a'.repeat(24);
const b = 'b'.repeat(24);
const x = 'A'.repeat(32);
const y = 'B'.repeat(32);
const z = 'C'.repeat(32);
const ledger = (root, requested = []) => ({
  version: 1,
  revision: 1,
  rootDeviceId: root,
  authorized: [root],
  requested,
});
function query(value) {
  return {
    select() {
      return this;
    },
    async lean() {
      return structuredClone(value);
    },
  };
}
function match(record, filter) {
  return Object.entries(filter).every(([key, val]) => {
    if (key === '$or') return val.some((f) => match(record, f));
    if (val && typeof val === 'object' && '$in' in val) return val.$in.includes(record[key]);
    return record[key] === val;
  });
}
function fixtures(enabled = true) {
  const users = [
    { _id: a, status: 'active', deviceTrust: ledger(x, [y]) },
    { _id: b, status: 'active', deviceTrust: ledger(z) },
  ];
  const records = [
    {
      userId: a,
      deviceId: x,
      status: 'pending',
      signingKey: 'signature',
      agreementKey: 'agreement',
    },
    { userId: a, deviceId: y, status: 'pending' },
    { userId: b, deviceId: z, status: 'pending' },
  ];
  let reads = 0;
  const model = (rows) => ({
    findOne(f) {
      reads++;
      return query(rows.find((r) => match(r, f)));
    },
    find(f) {
      reads++;
      return query(rows.filter((r) => match(r, f)));
    },
  });
  return {
    users,
    records,
    policy: createDeviceAuthorization({
      userModel: model(users),
      deviceModel: model(records),
      enabled,
    }),
    reads: () => reads,
  };
}
test('enforcement must be explicitly enabled and rejects invalid configuration', () => {
  assert.equal(enforcementEnabled('off'), false);
  assert.equal(enforcementEnabled('on'), true);
  assert.throws(() => enforcementEnabled('true'));
});
test('disabled rollout preserves behavior without ledger or registry calls', async () => {
  const f = fixtures(false);
  await f.policy.assertSource(a, y);
  assert.deepEqual(await f.policy.activeAuthorizedIds(a, [x, y]), new Set([x, y]));
  const records = [{ senderAccountId: a, senderDeviceId: y }];
  assert.equal(await f.policy.filterPendingSenders(records), records);
  assert.equal(f.reads(), 0);
});
test('source gate requires current initialized ledger and matching active registration', async () => {
  const f = fixtures();
  await f.policy.assertSource(a, x, { signingKey: 'signature', agreementKey: 'agreement' });
  await assert.rejects(f.policy.assertSource(a, x, { signingKey: 'other' }), {
    code: 'CRYPTO_DEVICE_UNAUTHORIZED',
  });
  await assert.rejects(f.policy.assertSource(a, y), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  await assert.rejects(f.policy.assertSource(b, x), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  f.records[0].status = 'retired';
  await assert.rejects(f.policy.assertSource(a, x), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  f.records[0].status = 'pending';
  delete f.users[0].deviceTrust;
  await assert.rejects(f.policy.assertSource(a, x), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  f.users[0].deviceTrust = initialDeviceTrust();
  await assert.rejects(f.policy.assertSource(a, x), { code: 'CRYPTO_DEVICE_UNAUTHORIZED' });
  f.users[0].deviceTrust = { version: 1 };
  await assert.rejects(f.policy.assertSource(a, x), { code: 'CRYPTO_TRUST_INVALID' });
});
test('peer and pending sender filters exclude unauthorized, inactive and wrong-account registrations', async () => {
  const f = fixtures();
  assert.deepEqual(await f.policy.activeAuthorizedIds(a, [x, y, z]), new Set([x]));
  const rows = [
    { senderAccountId: a, senderDeviceId: x },
    { senderAccountId: a, senderDeviceId: y },
    { senderAccountId: b, senderDeviceId: z },
    { senderAccountId: a, senderDeviceId: z },
  ];
  assert.deepEqual(await f.policy.filterPendingSenders(rows), [rows[0], rows[2]]);
  f.records[0].status = 'retired';
  f.users[1].status = 'disabled';
  assert.deepEqual(await f.policy.filterPendingSenders(rows), []);
  assert.deepEqual(await f.policy.activeAuthorizedIds(a, [x, y]), new Set());
});
