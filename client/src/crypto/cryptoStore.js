import {
  createCryptoIdentity,
  readCryptoIdentity,
  saveCryptoIdentity,
  validateCryptoPassphrase,
} from './cryptoIdentity.js';

import { acquireCryptoOwnership } from './cryptoOwnership.js';

import { registerLocalCryptoDevice } from './cryptoRegistration.js';

import { ensureCurrentIdentity } from '../api/authApi.js';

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
   OPEN PROTECTED CRYPTO STORE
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
       OPEN EXISTING PROTECTED KEY STORAGE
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
    } finally {
      passphrase = '';
    }

    signal?.throwIfAborted();

    const keys = getPublicKeys(machine);

    if (existing) {
      assertMatchingKeys(existing.keys, keys);
    }

    await ensureCurrentIdentity(expectedIdentity);

    signal?.throwIfAborted();

    /*
     * Persist local identity before sending
     * registration over the network.
     *
     * A network failure must not cause the
     * next attempt to generate another device.
     */

    const metadata =
      existing ??
      saveCryptoIdentity(accountId, {
        ...identity,
        keys,
      });

    /* ====================================
       REGISTER CRYPTOGRAPHIC DEVICE
       ==================================== */

    const registration = await registerLocalCryptoDevice({
      machine,

      keysUploadType: sdk.RequestType.KeysUpload,

      identity: metadata,

      sessionId,

      signal,
    });

    await ensureCurrentIdentity(expectedIdentity);

    signal?.throwIfAborted();

    /* ====================================
       RETURN PROTECTED ENGINE LEASE
       ==================================== */

    let closed = false;

    return {
      identity: metadata,

      registration,

      async close() {
        if (closed) return;

        closed = true;

        /*
         * Close the engine before allowing
         * another tab to acquire its store.
         */

        machine.close();

        machine = null;

        await releaseOwnership();
      },
    };
  } catch (error) {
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
