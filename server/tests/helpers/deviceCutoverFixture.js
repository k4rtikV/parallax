// In-memory test fixture only. It cannot prove MongoDB transaction semantics.
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { canonicalJson, signedKeyDigest } from '../../src/security/matrixKeyValidation.js';

export const accountId = '0123456789abcdef01234567';
export const sessionId = '01234567-1234-4123-8123-0123456789ab';
export const username = '_cutover';
export const database = 'parallax_dev';
export const rawKey = (pair) =>
  pair.publicKey
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('base64')
    .replace(/=+$/, '');

export function signedDevice(userId = accountId, slot = 0) {
  const deviceId = randomUUID().replaceAll('-', '').toUpperCase();
  const id = '@' + userId + ':parallax.invalid';
  const pair = generateKeyPairSync('ed25519');
  const signingKey = rawKey(pair),
    agreementKey = rawKey(generateKeyPairSync('x25519'));
  const signature = (message) =>
    sign(null, Buffer.from(message), pair.privateKey).toString('base64').replace(/=+$/, '');
  const signed = (value) => ({
    ...value,
    signatures: { [id]: { ['ed25519:' + deviceId]: signature(canonicalJson(value)) } },
  });
  const deviceKeys = signed({
    user_id: id,
    device_id: deviceId,
    algorithms: ['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'],
    keys: { ['ed25519:' + deviceId]: signingKey, ['curve25519:' + deviceId]: agreementKey },
  });
  const key = signed({ key: rawKey(generateKeyPairSync('x25519')), fallback: true });
  return {
    signature,
    signed,
    record: {
      _id: deviceId,
      userId,
      deviceId,
      slot,
      matrixUserId: id,
      status: 'pending',
      signingKey,
      agreementKey,
      deviceKeys: canonicalJson(deviceKeys),
      inventoryRevision: 0,
      keyInventory: {
        entries: [
          {
            id: 'signed_curve25519:fallback',
            key: key.key,
            kind: 'fallback',
            state: 'fallback-ready',
            digest: signedKeyDigest(key),
            signedJson: canonicalJson(key),
          },
        ],
      },
    },
  };
}

function get(object, key) {
  return key.split('.').reduce((v, k) => v?.[k], object);
}
function matches(record, filter) {
  return Object.entries(filter).every(([key, value]) => {
    if (key === '$or') return value.some((f) => matches(record, f));
    const actual = get(record, key);
    if (value && typeof value === 'object' && '$in' in value) return value.$in.includes(actual);
    if (value && typeof value === 'object' && '$exists' in value)
      return (actual !== undefined) === value.$exists;
    return actual === value;
  });
}
export function createFixture() {
  const users = [{ _id: accountId, username, status: 'active' }];
  const devices = [];
  const query = (value) =>
    Object.assign(Promise.resolve(structuredClone(value)), {
      select() {
        return this;
      },
      session() {
        return this;
      },
      sort() {
        return this;
      },
      limit() {
        return this;
      },
      async lean() {
        return structuredClone(value);
      },
    });
  const model = (rows) => ({
    findOne(filter) {
      return query(rows.find((r) => matches(r, filter)));
    },
    find(filter) {
      return query(rows.filter((r) => matches(r, filter)));
    },
    async create(record) {
      if (rows.some((r) => r.userId === record.userId && r.slot === record.slot))
        throw Object.assign(new Error('Duplicate fixture slot'), { code: 11000 });
      const created = { ...structuredClone(record), _id: record.deviceId, createdAt: new Date() };
      rows.push(created);
      return structuredClone(created);
    },
    async exists(filter) {
      return rows.some((r) => matches(r, filter));
    },
    async updateOne(filter, update) {
      const record = rows.find((r) => matches(r, filter));
      if (!record) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
      Object.assign(record, structuredClone(update.$set));
      return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    },
  });
  return {
    users,
    devices,
    userModel: model(users),
    deviceModel: model(devices),
    runTransaction: async (work) => {
      const beforeUsers = structuredClone(users),
        beforeDevices = structuredClone(devices);
      try {
        return await work({ fixture: true });
      } catch (error) {
        users.splice(0, users.length, ...beforeUsers);
        devices.splice(0, devices.length, ...beforeDevices);
        throw error;
      }
    },
  };
}
