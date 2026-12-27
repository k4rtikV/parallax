import { CRYPTO_DEVICE_LIMIT } from '../models/CryptoDevice.js';
import { ApiError } from '../errors/ApiError.js';

export const TRUST_DEVICE_ID = /^[A-F0-9]{32}$/;
export const TRUST_FINGERPRINT = /^[A-F0-9]{64}$/;

// No schema default: accounts created before this phase must not acquire
// bootstrap eligibility just by being read or signing in.
export function initialDeviceTrust() {
  return { version: 1, revision: 0, rootDeviceId: null, authorized: [], requested: [] };
}

function idList(value) {
  return (
    Array.isArray(value) &&
    value.length <= CRYPTO_DEVICE_LIMIT &&
    value.every((id) => typeof id === 'string' && TRUST_DEVICE_ID.test(id)) &&
    new Set(value).size === value.length
  );
}

export function validDeviceTrust(value) {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length !== 5 ||
    value.version !== 1 ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    !idList(value.authorized) ||
    !idList(value.requested) ||
    value.authorized.length + value.requested.length > CRYPTO_DEVICE_LIMIT ||
    value.requested.some((id) => value.authorized.includes(id))
  )
    return false;

  if (value.rootDeviceId === null)
    return value.revision === 0 && value.authorized.length === 0 && value.requested.length === 0;

  return (
    value.revision > 0 &&
    typeof value.rootDeviceId === 'string' &&
    TRUST_DEVICE_ID.test(value.rootDeviceId) &&
    value.authorized.includes(value.rootDeviceId)
  );
}

export function checkDeviceTrust(value) {
  if (value === undefined) return null;
  if (!validDeviceTrust(value))
    throw new ApiError(409, 'CRYPTO_TRUST_INVALID', 'Account device authorization is unavailable.');
  return value;
}

export function publicDeviceTrust(value) {
  if (value === null)
    return {
      state: 'migration-required',
      revision: null,
      rootDeviceId: null,
      authorized: [],
      requested: [],
    };

  return {
    state: value.rootDeviceId === null ? 'bootstrap-required' : 'initialized',
    revision: value.revision,
    rootDeviceId: value.rootDeviceId,
    authorized: [...value.authorized],
    requested: [...value.requested],
  };
}
