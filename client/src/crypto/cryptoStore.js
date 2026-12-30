import {
  createCryptoIdentity,
  readCryptoIdentity,
  saveCryptoIdentity,
  validateCryptoPassphrase,
} from './cryptoIdentity.js';

import { acquireCryptoOwnership } from './cryptoOwnership.js';

import { registerLocalCryptoDevice } from './cryptoRegistration.js';

import { maintainCryptoKeys } from './cryptoMaintenance.js';

import { ensureCurrentIdentity } from '../api/authApi.js';
import { createPeerVerification } from './peerVerification.js';
import { openEncryptedHistory } from './encryptedHistory.js';

let sdkPromise;

/* ========================================
   LAZY LOAD MATRIX WASM
   ======================================== */

async function loadCryptoSdk() {
  if (!sdkPromise) {
    sdkPromise = import('@matrix-org/matrix-sdk-crypto-wasm')
      .then(async (sdk) => {
        await sdk.initAsync();

        return sdk;
      })
      .catch((error) => {
        sdkPromise = null;

        throw error;
      });
  }

  return sdkPromise;
}

function getPublicKeys(machine) {
  const keys = machine.identityKeys;

  return {
    ed25519: keys.ed25519.toBase64(),

    curve25519: keys.curve25519.toBase64(),
  };
}

function assertMatchingKeys(expected, actual) {
  if (expected.ed25519 !== actual.ed25519 || expected.curve25519 !== actual.curve25519) {
    throw new Error(
      'The original cryptographic identity could not be restored. No replacement identity will be accepted.',
    );
  }
}

/* ========================================
   PROTECTED CRYPTO-STORE LIFECYCLE
   ======================================== */

export async function openCryptoStore({ accountId, sessionId, passphrase, mode, signal }) {
  validateCryptoPassphrase(passphrase);

  if (mode !== 'setup' && mode !== 'unlock') {
    throw new Error('Invalid crypto-store operation.');
  }

  if (!globalThis.isSecureContext || !globalThis.indexedDB) {
    throw new Error('Protected browser storage is unavailable.');
  }

  const expectedIdentity = {
    user: {
      id: accountId,
    },

    session: {
      id: sessionId,
    },
  };

  signal?.throwIfAborted();

  const releaseOwnership = await acquireCryptoOwnership(accountId);

  let machine = null;
  let history = null;

  try {
    signal?.throwIfAborted();

    await ensureCurrentIdentity(expectedIdentity);

    signal?.throwIfAborted();

    const existing = readCryptoIdentity(accountId);

    if (mode === 'setup' && existing) {
      throw new Error(
        'Encryption has already been configured. Unlock your existing identity instead.',
      );
    }

    if (mode === 'unlock' && !existing) {
      throw new Error('No existing encryption identity was found.');
    }

    const identity = existing ?? createCryptoIdentity(accountId);

    const sdk = await loadCryptoSdk();

    signal?.throwIfAborted();

    /* ====================================
       OPEN PROTECTED STORAGE
       ==================================== */

    try {
      machine = await sdk.OlmMachine.initialize(
        new sdk.UserId(identity.userId),

        new sdk.DeviceId(identity.deviceId),

        identity.storeName,

        passphrase,
      );
    } catch {
      throw new Error(
        mode === 'unlock'
          ? 'Unable to unlock encryption. Check your passphrase or local browser storage.'
          : 'Unable to initialize protected encryption storage.',
      );
    }

    signal?.throwIfAborted();

    const keys = getPublicKeys(machine);

    if (existing) {
      assertMatchingKeys(existing.keys, keys);
    }

    history = await openEncryptedHistory({ identity, passphrase });
    passphrase = '';

    await ensureCurrentIdentity(expectedIdentity);

    signal?.throwIfAborted();

    const metadata =
      existing ??
      saveCryptoIdentity(accountId, {
        ...identity,
        keys,
      });

    /* ====================================
       INITIAL DEVICE REGISTRATION
       ==================================== */

    const registration = await registerLocalCryptoDevice({
      machine,

      keysUploadType: sdk.RequestType.KeysUpload,

      identity: metadata,

      sessionId,

      signal,
    });

    signal?.throwIfAborted();

    /* ====================================
       VERIFY DEVICE AND SYNCHRONIZE KEYS
       ==================================== */

    const maintenance = await maintainCryptoKeys({
      machine,

      sdk,

      identity: metadata,

      sessionId,

      signal,
    });

    /*
     * Verify authentication once more
     * after all asynchronous operations.
     */

    await ensureCurrentIdentity(expectedIdentity);

    signal?.throwIfAborted();

    /* ====================================
       PROTECTED ENGINE LEASE
       ==================================== */

    let closed = false;
    const peers = createPeerVerification({ machine, sdk, identity: metadata, sessionId, history });

    return {
      peers,
      messages: peers.messages,
      deviceTrust: peers.deviceTrust,
      sessionId,
      identity: metadata,

      registration,

      maintenance,

      async close() {
        if (closed) return;

        closed = true;

        await peers.close();
        history.close();
        machine.close();

        machine = null;

        await releaseOwnership();
      },
    };
  } catch (error) {
    history?.close();
    if (machine) {
      try {
        machine.close();

        machine = null;
      } catch {
        throw new Error(
          'Crypto-store cleanup failed. Reload this tab before attempting to unlock again.',
        );
      }
    }

    await releaseOwnership();

    throw error;
  } finally {
    passphrase = '';
  }
}
