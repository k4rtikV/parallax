import { listCryptoDevices, publishCryptoDevice } from '../api/cryptoApi.js';

import { AuthApiError } from '../api/authApi.js';

function conflict() {
  return new AuthApiError(
    409,
    'CRYPTO_DEVICE_CONFLICT',
    'The registered device does not match your local cryptographic identity.',
  );
}

function assertMatchingDevice(device, identity) {
  if (
    device.deviceId !== identity.deviceId ||
    device.matrixUserId !== identity.userId ||
    device.keys.ed25519 !== identity.keys.ed25519 ||
    device.keys.curve25519 !== identity.keys.curve25519
  ) {
    throw conflict();
  }
}

function assertMatchingUpload(keyUpload, identity) {
  const deviceKeys = keyUpload?.device_keys;

  if (
    deviceKeys?.user_id !== identity.userId ||
    deviceKeys?.device_id !== identity.deviceId ||
    deviceKeys.keys?.[`ed25519:${identity.deviceId}`] !== identity.keys.ed25519 ||
    deviceKeys.keys?.[`curve25519:${identity.deviceId}`] !== identity.keys.curve25519
  ) {
    throw conflict();
  }

  const oneTimeKeys = keyUpload.one_time_keys;

  if (
    !oneTimeKeys ||
    typeof oneTimeKeys !== 'object' ||
    Array.isArray(oneTimeKeys) ||
    Object.keys(oneTimeKeys).length === 0
  ) {
    throw new Error('The SDK did not generate an initial one-time key bundle.');
  }
}

/* ========================================
   REGISTER OR RECONCILE LOCAL DEVICE
   ======================================== */

export async function registerLocalCryptoDevice({
  machine,

  keysUploadType,

  identity,

  sessionId,

  signal,

  listDevices = listCryptoDevices,

  publishDevice = publishCryptoDevice,
}) {
  signal?.throwIfAborted();

  const devices = await listDevices(signal);

  signal?.throwIfAborted();

  /*
   * Reject records belonging to an
   * unexpected authenticated account.
   */

  if (devices.some((device) => device.matrixUserId !== identity.userId)) {
    throw conflict();
  }

  const existing = devices.find((device) => device.deviceId === identity.deviceId);

  if (existing) {
    if (existing.status === 'retired') {
      throw new AuthApiError(
        409,
        'CRYPTO_DEVICE_RETIRED',
        'This cryptographic device has been permanently retired.',
      );
    }
    assertMatchingDevice(existing, identity);
  }

  /*
   * Ask Matrix for the actual signed
   * outgoing requests. Never construct
   * replacement keys or signatures here.
   */

  const requests = await machine.outgoingRequests();

  try {
    signal?.throwIfAborted();

    const uploads = requests.filter((request) => request.type === keysUploadType);

    if (uploads.length > 1) {
      throw new Error('Unexpected multiple key-upload requests.');
    }

    const upload = uploads[0];

    /* Previously acknowledged registration. */

    if (!upload && existing) {
      return {
        device: existing,

        keyMaintenancePending: false,
      };
    }

    if (!upload) {
      throw new Error(
        'No initial key-upload request is available. Existing encryption keys will not be replaced.',
      );
    }

    const keyUpload = JSON.parse(upload.body);

    /*
     * Subsequent one-time or fallback
     * key updates are not supported by
     * the initial registration endpoint.
     *
     * Never mark those requests as sent.
     */

    if (existing && !keyUpload.device_keys) {
      return {
        device: existing,

        keyMaintenancePending: true,
      };
    }

    assertMatchingUpload(keyUpload, identity);

    /*
     * Both fresh publication and an
     * unacknowledged initial registration
     * use the same idempotent PUT endpoint.
     */

    const response = await publishDevice({
      deviceId: identity.deviceId,

      sessionId,

      keyUpload,

      signal,
    });

    signal?.throwIfAborted();

    assertMatchingDevice(response.device, identity);

    const expectedCount = Object.keys(keyUpload.one_time_keys).length;

    if (
      response.one_time_key_counts?.signed_curve25519 !== expectedCount ||
      response.device.oneTimeKeyCount !== expectedCount
    ) {
      throw new Error('The server key count does not match the published bundle.');
    }

    /*
     * Acknowledge only the successfully
     * persisted key upload.
     *
     * Do not acknowledge unrelated key
     * queries, claims or backup requests.
     */

    await machine.markRequestAsSent(
      upload.id,

      upload.type,

      JSON.stringify({
        one_time_key_counts: response.one_time_key_counts,
      }),
    );

    signal?.throwIfAborted();

    return {
      device: response.device,

      keyMaintenancePending: false,
    };
  } finally {
    for (const request of requests) {
      request.free?.();
    }
  }
}
