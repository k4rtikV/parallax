// Application authorization metadata only. The Matrix device signing key signs
// a domain-separated request; no new encryption protocol or key is introduced.
export const DEVICE_TRUST_DOMAIN = 'parallax:account-device-trust:v1';
export const DEVICE_FINGERPRINT_DOMAIN = 'parallax:device-fingerprint:v1';
export const DEVICE_TRUST_ACTIONS = Object.freeze(['bootstrap', 'request', 'approve', 'retire']);

export function deviceTrustBinding({ action, revision, targetDeviceId, fingerprint }) {
  return JSON.stringify([action, revision, targetDeviceId, fingerprint]);
}

export function deviceTrustSignatureMessage({ accountId, deviceId, sessionId, nonce, fallbackId }) {
  return JSON.stringify([DEVICE_TRUST_DOMAIN, accountId, deviceId, sessionId, nonce, fallbackId]);
}
