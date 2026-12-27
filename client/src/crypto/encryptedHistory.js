import { ACCOUNT_ID, DEVICE_ID, matches } from '@parallax/shared';

export const HISTORY_LIMIT = 500;
export const HISTORY_SCAN_BATCH = 16;
const DOMAIN = 'parallax:encrypted-history:v1';
const encode = (value) => new TextEncoder().encode(value);
const decode = (value) => new TextDecoder('utf-8', { fatal: true }).decode(value);

function b64(value) {
  let output = '';
  for (let i = 0; i < value.length; i += 8192)
    output += String.fromCharCode(...value.subarray(i, i + 8192));
  return btoa(output);
}
function unb64(value) {
  if (typeof value !== 'string') throw new Error('Encrypted history is corrupted.');
  return Uint8Array.from(atob(value), (x) => x.charCodeAt(0));
}
function waitRequest(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error || new Error('Encrypted history storage is unavailable.'));
  });
}

async function openBackend(identity) {
  const request = indexedDB.open(
    'parallax-history-v1-' + identity.accountId + '-' + identity.deviceId,
    1,
  );
  request.onupgradeneeded = () => {
    const store = request.result.createObjectStore('encrypted');
    store.put(b64(crypto.getRandomValues(new Uint8Array(32))), 'salt');
  };
  const db = await waitRequest(request);
  db.onversionchange = () => db.close();
  return {
    async get(key) {
      return waitRequest(db.transaction('encrypted').objectStore('encrypted').get(key));
    },
    async listIds(after, limit) {
      if (after === 'ffffffffffffffffffffffff') return [];
      const range = IDBKeyRange.bound(
        after ?? '000000000000000000000000',
        'ffffffffffffffffffffffff',
        after !== null,
      );
      return waitRequest(
        db.transaction('encrypted').objectStore('encrypted').getAllKeys(range, limit),
      );
    },
    async put(key, value) {
      const tx = db.transaction('encrypted', 'readwrite', { durability: 'strict' });
      const finished = new Promise((resolve, reject) => {
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error || new Error('Encrypted history write was aborted.'));
        tx.onerror = () => reject(tx.error || new Error('Encrypted history write failed.'));
      });
      tx.objectStore('encrypted').put(value, key);
      await finished;
    },
    close() {
      db.close();
    },
  };
}

export async function openEncryptedHistory({ identity, passphrase, backend }) {
  if (!matches(ACCOUNT_ID, identity.accountId) || !matches(DEVICE_ID, identity.deviceId))
    throw new Error('Invalid history identity.');
  const storage = backend ?? (await openBackend(identity));
  let key;
  try {
    const salt = unb64(await storage.get('salt'));
    if (salt.length !== 32) throw new Error('Invalid encrypted history salt.');
    const raw = encode(passphrase);
    try {
      const material = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveKey']);
      const context = encode(JSON.stringify([DOMAIN, identity.accountId, identity.deviceId]));
      const domainSalt = new Uint8Array(salt.length + context.length);
      domainSalt.set(salt);
      domainSalt.set(context, salt.length);
      key = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: domainSalt, iterations: 600000, hash: 'SHA-256' },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    } finally {
      raw.fill(0);
      passphrase = '';
    }
    const aad = (id) => {
      if (!matches(ACCOUNT_ID, id)) throw new Error('Invalid conversation history scope.');
      return encode(JSON.stringify([DOMAIN, identity.accountId, identity.deviceId, id]));
    };
    let closed = false;
    function assertOpen() {
      if (closed || !key) throw new Error('Encryption is locked.');
    }
    return {
      async listIds(after = null) {
        assertOpen();
        if (after !== null && !matches(ACCOUNT_ID, after))
          throw new Error('Invalid local history cursor.');
        const keys = await storage.listIds(after, HISTORY_SCAN_BATCH + 1);
        assertOpen();
        if (
          !Array.isArray(keys) ||
          keys.length > HISTORY_SCAN_BATCH + 1 ||
          keys.some(
            (id, i) =>
              !matches(ACCOUNT_ID, id) ||
              ((i > 0 || after !== null) && id <= (i > 0 ? keys[i - 1] : after)),
          )
        )
          throw new Error('Invalid local history directory.');
        const ids = keys.slice(0, HISTORY_SCAN_BATCH);
        return { ids, nextCursor: keys.length > HISTORY_SCAN_BATCH ? ids.at(-1) : null };
      },
      async read(id) {
        assertOpen();
        const context = aad(id);
        const stored = await storage.get(id);
        if (stored === undefined || stored === null) return [];
        try {
          const iv = unb64(stored.iv);
          if (stored.version !== 1 || iv.length !== 12)
            throw new Error('Invalid encrypted history.');
          const raw = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: context },
            key,
            unb64(stored.data),
          );
          const rows = JSON.parse(decode(raw));
          if (!Array.isArray(rows) || rows.length > HISTORY_LIMIT)
            throw new Error('Invalid history records.');
          return rows;
        } catch {
          throw new Error(
            'Unable to decrypt local history. Existing encrypted history was preserved.',
          );
        }
      },
      async write(id, rows) {
        assertOpen();
        const context = aad(id);
        if (!Array.isArray(rows) || rows.length > HISTORY_LIMIT)
          throw new Error('This conversation has reached the local history limit (500 messages).');
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv, additionalData: context },
          key,
          encode(JSON.stringify(rows)),
        );
        await storage.put(id, { version: 1, iv: b64(iv), data: b64(new Uint8Array(encrypted)) });
      },
      close() {
        closed = true;
        key = null;
        storage.close();
      },
    };
  } catch (error) {
    storage.close();
    throw error;
  } finally {
    passphrase = '';
  }
}
