import { readDeviceTrust } from './deviceTrustService.js';
import { validDeviceTrust } from '../security/deviceTrustPolicy.js';
import { ApiError } from '../errors/ApiError.js';
import { ACCOUNT_ID, DEVICE_ID, matches } from '@parallax/shared';

// Immutable startup setting. Missing means the exact previous behavior.
export function enforcementEnabled(value = process.env.PARALLAX_DEVICE_AUTHORIZATION_ENFORCEMENT) {
  if (value === undefined || value === 'off') return false;
  if (value === 'on') return true;
  throw new Error('PARALLAX_DEVICE_AUTHORIZATION_ENFORCEMENT must be off or on.');
}
export function unauthorizedDevice() {
  return new ApiError(
    403,
    'CRYPTO_DEVICE_UNAUTHORIZED',
    'This encryption device is not authorized. Manage encryption devices in Settings.',
  );
}
export function authorizedIds(ledger) {
  return validDeviceTrust(ledger) && ledger.rootDeviceId !== null ? ledger.authorized : [];
}

export function createDeviceAuthorization({ userModel, deviceModel, enabled = false }) {
  async function canUse(accountId, deviceId) {
    if (!enabled) return true;
    if (!matches(ACCOUNT_ID, accountId) || !matches(DEVICE_ID, deviceId)) return false;
    return authorizedIds(await readDeviceTrust({ accountId, userModel })).includes(deviceId);
  }

  // Active device checks are repeated at the admission boundary, not cached.
  async function assertSource(accountId, deviceId, expectedKeys) {
    if (!enabled) return;
    if (!(await canUse(accountId, deviceId))) throw unauthorizedDevice();
    const record = await deviceModel
      .findOne({ userId: accountId, deviceId, status: 'pending' })
      .select('signingKey agreementKey')
      .lean();
    if (
      !record ||
      (expectedKeys &&
        (record.signingKey !== expectedKeys.signingKey ||
          (expectedKeys.agreementKey !== undefined &&
            record.agreementKey !== expectedKeys.agreementKey)))
    )
      throw unauthorizedDevice();
  }

  async function activeAuthorizedIds(accountId, ids) {
    if (!enabled) return new Set(ids);
    if (!ids.length) return new Set();
    const owner = await userModel
      .findOne({ _id: accountId, status: 'active' })
      .select('+deviceTrust')
      .lean();
    const allowed = authorizedIds(owner?.deviceTrust).filter((id) => ids.includes(id));
    if (allowed.length === 0) return new Set();
    const records = await deviceModel
      .find({ userId: accountId, deviceId: { $in: allowed }, status: 'pending' })
      .select('deviceId')
      .lean();
    return new Set(records.map((record) => record.deviceId).filter((id) => allowed.includes(id)));
  }

  // Each page has at most PENDING_SCAN_BATCH rows. Batch owner and registry
  // reads so a pending-inbox poll does not issue a query per conversation.
  async function filterPendingSenders(records) {
    if (!enabled || !records.length) return records;
    const pairs = records
      .map((row) => ({ accountId: String(row.senderAccountId), deviceId: row.senderDeviceId }))
      .filter(
        ({ accountId, deviceId }) => matches(ACCOUNT_ID, accountId) && matches(DEVICE_ID, deviceId),
      );
    if (!pairs.length) return [];
    const owners = await userModel
      .find({
        _id: { $in: [...new Set(pairs.map((pair) => pair.accountId))] },
        status: 'active',
      })
      .select('+deviceTrust')
      .lean();
    const byAccount = new Map(
      owners.map((owner) => [String(owner._id), new Set(authorizedIds(owner.deviceTrust))]),
    );
    const eligible = pairs.filter((pair) => byAccount.get(pair.accountId)?.has(pair.deviceId));
    if (!eligible.length) return [];
    const unique = [
      ...new Map(eligible.map((pair) => [pair.accountId + ':' + pair.deviceId, pair])).values(),
    ];
    const registered = await deviceModel
      .find({
        status: 'pending',
        $or: unique.map((pair) => ({ userId: pair.accountId, deviceId: pair.deviceId })),
      })
      .select('userId deviceId')
      .lean();
    const active = new Set(
      registered.map((record) => String(record.userId) + ':' + record.deviceId),
    );
    return records.filter((row) => {
      const accountId = String(row.senderAccountId);
      return (
        byAccount.get(accountId)?.has(row.senderDeviceId) &&
        active.has(accountId + ':' + row.senderDeviceId)
      );
    });
  }

  return { enabled, canUse, assertSource, activeAuthorizedIds, filterPendingSenders };
}
