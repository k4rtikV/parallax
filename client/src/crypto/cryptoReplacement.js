import { ensureCurrentIdentity } from '../api/authApi.js';
import { retireRegisteredCryptoDevice } from '../api/cryptoApi.js';
import { acquireCryptoOwnership } from './cryptoOwnership.js';
import { getMetadataKey, readCryptoIdentity } from './cryptoIdentity.js';

/*
 * Preserve the inaccessible encrypted IndexedDB store. Only move its public
 * metadata out of the active slot, after confirmed retirement on the server.
 */
export function archiveCryptoIdentity(accountId, deviceId, storage = globalThis.localStorage) {
  const current = readCryptoIdentity(accountId, storage);
  if (!current || current.deviceId !== deviceId)
    throw new Error('The local encryption identity changed. Reload and try again.');

  const activeKey = getMetadataKey(accountId);
  const archiveKey = `parallax:crypto:retired:v1:${accountId}:${deviceId}`;
  const serialized = JSON.stringify(current);
  const previousArchive = storage.getItem(archiveKey);
  if (previousArchive !== null && previousArchive !== serialized) {
    throw new Error('The old encryption metadata could not be archived safely.');
  }

  storage.setItem(archiveKey, serialized);
  if (
    storage.getItem(archiveKey) !== serialized ||
    readCryptoIdentity(accountId, storage)?.deviceId !== deviceId
  ) {
    throw new Error('The old encryption metadata could not be archived safely.');
  }
  storage.removeItem(activeKey);
}

export async function retireLocalCryptoIdentity({
  accountId,
  sessionId,
  deviceId,
  password,
  signal,
  storage = globalThis.localStorage,
  acquireOwnership = acquireCryptoOwnership,
  checkIdentity = ensureCurrentIdentity,
  retireDevice = retireRegisteredCryptoDevice,
}) {
  const expected = { user: { id: accountId }, session: { id: sessionId } };
  signal?.throwIfAborted();
  const release = await acquireOwnership(accountId);
  try {
    signal?.throwIfAborted();
    if (readCryptoIdentity(accountId, storage)?.deviceId !== deviceId) {
      throw new Error('The local encryption identity changed. Reload and try again.');
    }
    await checkIdentity(expected);
    signal?.throwIfAborted();
    await retireDevice({ deviceId, sessionId, password, signal });
    password = '';
    signal?.throwIfAborted();
    await checkIdentity(expected);
    signal?.throwIfAborted();
    archiveCryptoIdentity(accountId, deviceId, storage);
  } finally {
    password = '';
    await release();
  }
}
