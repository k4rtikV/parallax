import { AuthApiError } from './authApi.js';

const BASE_URL = '/api/crypto';

const ERROR_MESSAGES = {
  AUTHENTICATION_REQUIRED: 'Please sign in again.',

  SESSION_CHANGED: 'Your authenticated session has changed.',

  DATABASE_UNAVAILABLE: 'The device registry is temporarily unavailable.',

  INVALID_CRYPTO_KEY_BUNDLE: 'The server rejected the cryptographic key bundle.',

  INVALID_CRYPTO_SIGNATURE: 'The server could not verify the device key signatures.',

  CRYPTO_DEVICE_CONFLICT: 'The server already holds a different key bundle for this device.',

  CRYPTO_KEYS_ALREADY_REGISTERED:
    'These cryptographic keys are already registered to another device.',

  CRYPTO_DEVICE_LIMIT_REACHED: 'Your account has reached its five-device limit.',

  CRYPTO_RATE_LIMITED: 'Too many device registration requests. Try again later.',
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
    device.status !== 'pending' ||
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
