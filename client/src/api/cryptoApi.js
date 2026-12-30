import { AuthApiError } from './authApi.js';

const BASE_URL = '/api/crypto';

const ERROR_MESSAGES = {
  AUTHENTICATION_REQUIRED: 'Please sign in again.',

  SESSION_CHANGED: 'Your authenticated session has changed.',

  DATABASE_UNAVAILABLE: 'The device registry is temporarily unavailable.',

  INVALID_CRYPTO_KEY_BUNDLE: 'The server rejected the cryptographic key bundle.',

  INVALID_CRYPTO_SIGNATURE: 'The server could not verify the device key signatures.',

  CRYPTO_DEVICE_RETIRED: 'This cryptographic device has been permanently retired.',
  CRYPTO_DEVICE_NOT_FOUND: 'The registered cryptographic device was not found.',
  INVALID_CREDENTIALS: 'Incorrect account password.',
  LOGIN_RATE_LIMITED: 'Too many password attempts. Please try again later.',

  CRYPTO_DEVICE_CONFLICT: 'The server already holds a different key bundle for this device.',

  CRYPTO_KEYS_ALREADY_REGISTERED:
    'These cryptographic keys are already registered to another device.',

  CRYPTO_DEVICE_LIMIT_REACHED: 'Your account has reached its five-device limit.',

  CRYPTO_RATE_LIMITED: 'Too many device registry requests. Try again later.',
  CRYPTO_TRUST_DENIED: 'This device is not eligible for that authorization action.',
  CRYPTO_TRUST_CHANGED: 'Device authorization changed. Refresh the device list and try again.',
  CRYPTO_TRUST_MIGRATION_REQUIRED: 'This existing account requires explicit migration.',
  CRYPTO_TRUST_FINGERPRINT_MISMATCH: 'The target device fingerprint does not match.',
  CRYPTO_TRUST_INVALID: 'Account device authorization is unavailable.',
  CRYPTO_CHALLENGE_INVALID:
    'The authorization challenge expired or was already used. Refresh and try again.',
  CRYPTO_CHALLENGE_BUSY: 'Device authorization is busy. Please try again later.',
  CRYPTO_PROOF_INVALID: 'The server could not verify the device signature.',
  CRYPTO_DEVICE_UNAUTHORIZED: 'Authorize this encryption device in Settings.',
  CRYPTO_TRUST_RETIREMENT_REQUIRED: 'Retire this device from another authorized encryption device.',
  INVALID_CRYPTO_TRUST_REQUEST: 'The device authorization request is invalid.',
};

function invalidResponse() {
  return new AuthApiError(
    502,
    'INVALID_CRYPTO_RESPONSE',
    'The server returned invalid device information.',
  );
}

async function request(path, { method = 'GET', body, signal } = {}) {
  const timeout = AbortSignal.timeout(15000);

  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;

  let response;
  let data;

  try {
    response = await fetch(`${BASE_URL}${path}`, {
      method,

      credentials: 'same-origin',

      cache: 'no-store',

      redirect: 'error',

      signal: requestSignal,

      headers:
        body === undefined
          ? {
              Accept: 'application/json',
            }
          : {
              Accept: 'application/json',
              'Content-Type': 'application/json',
            },

      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (signal?.aborted) {
      throw error;
    }

    throw new AuthApiError(
      0,
      'NETWORK_ERROR',
      'Unable to reach the cryptographic device registry.',
    );
  }

  try {
    data = await response.json();
  } catch {
    throw invalidResponse();
  }

  if (!response.ok) {
    const code = data?.error?.code ?? 'REQUEST_FAILED';

    throw new AuthApiError(
      response.status,
      code,

      Object.hasOwn(ERROR_MESSAGES, code)
        ? ERROR_MESSAGES[code]
        : 'The device registration request failed.',
    );
  }

  return data;
}

/* ========================================
   VALIDATE PUBLIC DEVICE RECORDS
   ======================================== */

function isDeviceId(value) {
  return typeof value === 'string' && /^[A-F0-9]{32}$/.test(value);
}

function isPublicKey(value) {
  return typeof value === 'string' && /^[A-Za-z0-9+/]{43}$/.test(value);
}

export function validateRegisteredDevice(device) {
  if (
    !isDeviceId(device?.deviceId) ||
    typeof device.matrixUserId !== 'string' ||
    !/^@[a-f0-9]{24}:parallax\.invalid$/.test(device.matrixUserId) ||
    !isPublicKey(device.keys?.ed25519) ||
    !isPublicKey(device.keys?.curve25519) ||
    !['pending', 'retired'].includes(device.status) ||
    !Number.isInteger(device.oneTimeKeyCount) ||
    device.oneTimeKeyCount < 1 ||
    device.oneTimeKeyCount > 200 ||
    typeof device.createdAt !== 'string' ||
    !Number.isFinite(Date.parse(device.createdAt))
  ) {
    throw invalidResponse();
  }

  return {
    deviceId: device.deviceId,

    matrixUserId: device.matrixUserId,

    keys: {
      ed25519: device.keys.ed25519,

      curve25519: device.keys.curve25519,
    },

    status: device.status,

    oneTimeKeyCount: device.oneTimeKeyCount,

    createdAt: device.createdAt,
  };
}

/* ========================================
   LIST REGISTERED DEVICES
   ======================================== */

export async function listCryptoDevices(signal) {
  const data = await request('/devices', { signal });

  if (!Array.isArray(data?.devices) || data.devices.length > 5) {
    throw invalidResponse();
  }

  const devices = data.devices.map(validateRegisteredDevice);

  if (new Set(devices.map((device) => device.deviceId)).size !== devices.length) {
    throw invalidResponse();
  }

  return devices;
}

/* ========================================
   REGISTER INITIAL SIGNED KEYS
   ======================================== */

export async function publishCryptoDevice({ deviceId, sessionId, keyUpload, signal }) {
  if (!isDeviceId(deviceId)) {
    throw new AuthApiError(
      400,
      'INVALID_CRYPTO_DEVICE_ID',
      'Invalid cryptographic device identifier.',
    );
  }

  const data = await request(
    `/devices/${deviceId}`,

    {
      method: 'PUT',

      body: {
        sessionId,
        keyUpload,
      },

      signal,
    },
  );

  const device = validateRegisteredDevice(data?.device);

  const count = data?.one_time_key_counts?.signed_curve25519;

  if (
    device.deviceId !== deviceId ||
    device.status !== 'pending' ||
    !Number.isInteger(count) ||
    count !== device.oneTimeKeyCount
  ) {
    throw invalidResponse();
  }

  return {
    device,

    one_time_key_counts: {
      signed_curve25519: count,
    },
  };
}

export async function retireRegisteredCryptoDevice({ deviceId, sessionId, password, signal }) {
  if (!isDeviceId(deviceId))
    throw new AuthApiError(
      400,
      'INVALID_CRYPTO_DEVICE_ID',
      'The cryptographic device identifier is invalid.',
    );
  const data = await request(`/devices/${deviceId}/retire`, {
    method: 'POST',
    body: { sessionId, password, confirm: 'RETIRE' },
    signal,
  });
  if (data?.deviceId !== deviceId || data.retired !== true || data.sessionId !== sessionId)
    throw invalidResponse();
  return true;
}

// These endpoints return account authorization metadata, independent of the
// device registry and independent of local contact-fingerprint verification.
export function validateDeviceTrust(value) {
  const fields = ['state', 'revision', 'rootDeviceId', 'authorized', 'requested'];
  if (value && Object.hasOwn(value, 'enforced')) {
    if (value.enforced !== true) throw invalidResponse();
    fields.push('enforced');
  }
  const validIds = (ids) =>
    Array.isArray(ids) &&
    ids.length <= 5 &&
    ids.every(isDeviceId) &&
    new Set(ids).size === ids.length;
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(value, field)) ||
    !validIds(value.authorized) ||
    !validIds(value.requested) ||
    value.authorized.length + value.requested.length > 5 ||
    value.requested.some((id) => value.authorized.includes(id))
  )
    throw invalidResponse();
  const { state, revision, rootDeviceId, authorized, requested } = value;
  const empty = rootDeviceId === null && authorized.length === 0 && requested.length === 0;
  if (
    !(state === 'migration-required' && revision === null && empty) &&
    !(state === 'bootstrap-required' && revision === 0 && empty) &&
    !(
      state === 'initialized' &&
      Number.isSafeInteger(revision) &&
      revision > 0 &&
      isDeviceId(rootDeviceId) &&
      authorized.includes(rootDeviceId)
    )
  )
    throw invalidResponse();
  return {
    state,
    revision,
    rootDeviceId,
    authorized: [...authorized],
    requested: [...requested],
    ...(value.enforced === true ? { enforced: true } : {}),
  };
}

export async function getDeviceTrust(signal) {
  return validateDeviceTrust(await request('/device-trust', { signal }));
}

export async function requestDeviceTrustChallenge(fields, signal) {
  const data = await request('/device-trust/challenge', { method: 'POST', body: fields, signal });
  if (
    !data ||
    Object.keys(data).length !== 2 ||
    !/^[A-Za-z0-9_-]{43}$/.test(data.nonce ?? '') ||
    typeof data.nonce !== 'string' ||
    !Number.isSafeInteger(data.revision) ||
    data.revision < 0
  )
    throw invalidResponse();
  return { nonce: data.nonce, revision: data.revision };
}

export async function commitDeviceTrust(fields, { nonce, signature }, signal) {
  return validateDeviceTrust(
    await request('/device-trust/commit', {
      method: 'POST',
      body: { ...fields, nonce, signature },
      signal,
    }),
  );
}
