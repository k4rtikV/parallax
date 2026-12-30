import { AuthApiError } from '../api/authApi.js';

const DOMAIN = 'parallax:crypto-maintenance:v1';

const ALGORITHM = 'signed_curve25519';

const ERROR_MESSAGES = {
  AUTHENTICATION_REQUIRED: 'Please sign in again.',

  SESSION_CHANGED: 'Your authenticated session has changed.',

  CRYPTO_DEVICE_UNAUTHORIZED: 'Authorize this device in Settings before synchronizing keys.',

  CRYPTO_PROOF_INVALID: 'The server could not verify this cryptographic device.',

  CRYPTO_CHALLENGE_INVALID: 'The device challenge has expired. Unlock again to retry.',

  CRYPTO_CHALLENGE_BUSY: 'Device verification is temporarily busy.',

  CRYPTO_FALLBACK_CHANGED: 'The fallback key state has changed. Unlock again to synchronize.',

  CRYPTO_KEY_CONFLICT: 'A cryptographic key conflicts with a previously registered key.',

  CRYPTO_KEY_INVENTORY_FULL: 'The cryptographic key inventory has reached its capacity.',

  CRYPTO_RATE_LIMITED: 'Too many maintenance requests. Try again later.',

  CRYPTO_INVENTORY_BUSY: 'The cryptographic inventory is temporarily busy.',

  DATABASE_UNAVAILABLE: 'The cryptographic registry is temporarily unavailable.',
};

function invalidResponse() {
  return new AuthApiError(
    502,
    'INVALID_CRYPTO_RESPONSE',
    'The server returned invalid key inventory information.',
  );
}

/* ========================================
   AUTHENTICATED HTTP TRANSPORT
   ======================================== */

async function requestMaintenance(path, body, signal) {
  const timeout = AbortSignal.timeout(15000);

  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;

  let response;
  let data;

  try {
    response = await fetch(path, {
      method: 'POST',

      credentials: 'same-origin',

      cache: 'no-store',

      redirect: 'error',

      signal: requestSignal,

      headers: {
        Accept: 'application/json',

        'Content-Type': 'application/json',
      },

      body: JSON.stringify(body),
    });

    data = await response.json();
  } catch (error) {
    if (signal?.aborted) {
      throw error;
    }

    throw new AuthApiError(
      0,
      'NETWORK_ERROR',
      'Unable to synchronize the cryptographic key inventory.',
    );
  }

  if (!response.ok) {
    const code = data?.error?.code ?? 'REQUEST_FAILED';

    throw new AuthApiError(
      response.status,

      code,

      Object.hasOwn(ERROR_MESSAGES, code)
        ? ERROR_MESSAGES[code]
        : 'Cryptographic key maintenance failed.',
    );
  }

  return data;
}

/* ========================================
   VALIDATE SERVER INVENTORY
   ======================================== */

export function validateInventory(value) {
  if (
    !value ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    !Number.isInteger(value.availableOneTimeKeys) ||
    value.availableOneTimeKeys < 0 ||
    value.availableOneTimeKeys > 200 ||
    !Number.isInteger(value.totalRecordedKeys) ||
    value.totalRecordedKeys < value.availableOneTimeKeys ||
    value.totalRecordedKeys > 4096 ||
    typeof value.fallbackUsed !== 'boolean'
  ) {
    throw invalidResponse();
  }

  const fallbackId = value.fallbackKeyId;

  if (
    fallbackId !== null &&
    (typeof fallbackId !== 'string' ||
      !/^signed_curve25519:[A-Za-z0-9+/_=-]{1,128}$/.test(fallbackId))
  ) {
    throw invalidResponse();
  }

  if (fallbackId === null && value.fallbackUsed) {
    throw invalidResponse();
  }

  return {
    revision: value.revision,

    availableOneTimeKeys: value.availableOneTimeKeys,

    fallbackKeyId: fallbackId,

    fallbackUsed: value.fallbackUsed,

    totalRecordedKeys: value.totalRecordedKeys,
  };
}

export function buildMaintenanceMessage({
  accountId,
  deviceId,
  sessionId,
  nonce,
  fallbackId,
  upload,
}) {
  return JSON.stringify([DOMAIN, accountId, deviceId, sessionId, nonce, fallbackId, upload]);
}

/* ========================================
   MATRIX DEVICE SIGNATURE
   ======================================== */

async function signMaintenance(machine, identity, message) {
  const signatures = await machine.sign(message);

  try {
    const all = JSON.parse(signatures.asJSON());

    const signature = all[identity.userId]?.[`ed25519:${identity.deviceId}`];

    if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}$/.test(signature)) {
      throw new Error('The Matrix device signing key is unavailable.');
    }

    return signature;
  } finally {
    signatures.free?.();
  }
}

/* ========================================
   SYNCHRONIZE SDK KEY COUNTS
   ======================================== */

async function synchronizeCounts(machine, sdk, inventory) {
  const counts = new Map([[ALGORITHM, inventory.availableOneTimeKeys]]);

  const unusedFallbackKeys = new Set();

  if (inventory.fallbackKeyId !== null && !inventory.fallbackUsed) {
    unusedFallbackKeys.add(ALGORITHM);
  }

  /*
   * This increment has no message delivery
   * or device-list synchronization yet.
   *
   * Only the key inventory is supplied.
   */

  const events = await machine.receiveSyncChanges(
    '[]',

    new sdk.DeviceLists(),

    counts,

    unusedFallbackKeys,
  );

  for (const event of events ?? []) {
    event.free?.();
  }
}

/* ========================================
   VALIDATE MAINTENANCE UPLOAD SHAPE
   ======================================== */

function readMaintenanceUpload(request) {
  if (!request) {
    return 'null';
  }

  const payload = JSON.parse(request.body);

  if (
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    Object.keys(payload).some((key) => key !== 'one_time_keys' && key !== 'fallback_keys')
  ) {
    throw new Error('Unexpected SDK key-maintenance payload. Identity replacement is prohibited.');
  }

  let keyCount = 0;

  for (const keys of Object.values(payload)) {
    if (!keys || typeof keys !== 'object' || Array.isArray(keys)) {
      throw new Error('Invalid SDK key-maintenance payload.');
    }

    keyCount += Object.keys(keys).length;
  }

  if (keyCount === 0) {
    throw new Error('The SDK generated an empty key-maintenance request.');
  }

  return request.body;
}

/* ========================================
   COMPLETE MAINTENANCE OPERATION
   ======================================== */

export async function maintainCryptoKeys({
  machine,

  sdk,

  identity,

  sessionId,

  signal,

  request = requestMaintenance,
}) {
  signal?.throwIfAborted();

  const base = `/api/crypto/devices/${identity.deviceId}/inventory`;

  const challenge = await request(
    `${base}/challenge`,

    { sessionId },

    signal,
  );

  signal?.throwIfAborted();

  if (typeof challenge?.nonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(challenge.nonce)) {
    throw invalidResponse();
  }

  const initial = validateInventory(challenge.inventory);
  const enforced = challenge.enforced === true;
  if (
    (Object.hasOwn(challenge, 'enforced') && !enforced) ||
    (enforced && typeof challenge.publicationAllowed !== 'boolean') ||
    (!enforced && Object.hasOwn(challenge, 'publicationAllowed'))
  )
    throw invalidResponse();
  const proofOnly = enforced && !challenge.publicationAllowed;

  /*
   * Give the SDK actual server counts.
   * Let the SDK decide which keys need
   * to be generated or rotated.
   */

  if (!proofOnly) await synchronizeCounts(machine, sdk, initial);

  signal?.throwIfAborted();

  const requests = proofOnly ? [] : await machine.outgoingRequests();

  try {
    signal?.throwIfAborted();

    const uploads = requests.filter((item) => item.type === sdk.RequestType.KeysUpload);

    if (uploads.length > 1) {
      throw new Error('Unexpected multiple key-maintenance requests.');
    }

    const upload = uploads[0];

    const rawUpload = readMaintenanceUpload(upload);

    const message = buildMaintenanceMessage({
      accountId: identity.accountId,

      deviceId: identity.deviceId,

      sessionId,

      nonce: challenge.nonce,

      fallbackId: initial.fallbackKeyId,

      upload: rawUpload,
    });

    const signature = await signMaintenance(machine, identity, message);

    signal?.throwIfAborted();

    const result = await request(
      `${base}/maintenance`,

      {
        sessionId,

        nonce: challenge.nonce,

        upload: rawUpload,

        signature,
      },

      signal,
    );

    signal?.throwIfAborted();

    const inventory = validateInventory(result?.inventory);

    if (
      inventory.revision < initial.revision ||
      result.one_time_key_counts?.[ALGORITHM] !== inventory.availableOneTimeKeys
    ) {
      throw invalidResponse();
    }

    /*
     * Only acknowledge the exact SDK
     * upload accepted by the server.
     */

    if (upload) {
      await machine.markRequestAsSent(
        upload.id,

        upload.type,

        JSON.stringify({
          one_time_key_counts: {
            [ALGORITHM]: inventory.availableOneTimeKeys,
          },
        }),
      );
    }

    signal?.throwIfAborted();

    return {
      inventory,

      proofVerified: true,

      uploadedKeys: Boolean(upload),
      ...(enforced ? { enforced: true, publicationAllowed: !proofOnly } : {}),
    };
  } finally {
    for (const item of requests) {
      item.free?.();
    }
  }
}
