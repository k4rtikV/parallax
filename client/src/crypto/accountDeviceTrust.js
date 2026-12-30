import {
  deviceTrustBinding,
  deviceTrustSignatureMessage,
  validDeviceMigrationChallenge,
  deviceMigrationSignatureMessage,
} from '@parallax/shared';
import { ensureCurrentIdentity } from '../api/authApi.js';
import {
  getDeviceTrust,
  listCryptoDevices,
  requestDeviceTrustChallenge,
  commitDeviceTrust,
  validateDeviceTrust,
} from '../api/cryptoApi.js';

const HEX = /^[A-F0-9]{64}$/;
const directoryError = () =>
  new Error('Device authorization and registration data do not match. Refresh before continuing.');

export function deviceAuthorizationStatus(trust, device) {
  if (device.status === 'retired') return 'Retired';
  if (!trust) return 'Unknown';
  if (trust.state === 'migration-required') return 'Migration required';
  if (trust.authorized.includes(device.deviceId)) return 'Authorized';
  if (trust.requested.includes(device.deviceId)) return 'Pending approval';
  if (trust.state === 'bootstrap-required') return 'Not enrolled';
  return 'Not authorized';
}

export function matchingRegisteredDevice(identity, devices) {
  if (!identity) return null;
  return (
    devices.find(
      (device) =>
        device.deviceId === identity.deviceId &&
        device.matrixUserId === identity.userId &&
        device.keys.ed25519 === identity.keys.ed25519 &&
        device.keys.curve25519 === identity.keys.curve25519,
    ) ?? null
  );
}

export function matchingLocalDevice(identity, devices) {
  const registered = matchingRegisteredDevice(identity, devices);
  return registered?.status === 'pending' ? registered : null;
}

// A locked/unapproved browser can manage its encryption authorization but
// cannot access the messaging lease. The server is the actual security
// boundary; this is the fail-closed client presentation/operation gate.
export function messagingAccess(lease, deviceTrust) {
  if (!lease) return { allowed: false, enforced: false, reason: 'locked' };
  const trust = deviceTrust?.data?.trust;
  const enforced =
    lease.maintenance?.enforced === true ||
    trust?.enforced === true ||
    deviceTrust?.enforced === true;
  if (!enforced) return { allowed: true, enforced: false, reason: '' };
  if (!trust || trust.enforced !== true)
    return { allowed: false, enforced: true, reason: 'checking' };
  const local = matchingLocalDevice(lease.identity, deviceTrust.data.devices);
  if (!local || trust.state !== 'initialized' || !trust.authorized.includes(local.deviceId))
    return { allowed: false, enforced: true, reason: 'unauthorized' };
  if (lease.maintenance?.publicationAllowed === false)
    return { allowed: false, enforced: true, reason: 'reunlock' };
  return { allowed: true, enforced: true, reason: '' };
}

// Bracket account-owned reads with the authenticated session check. No local
// keys are required for state/directory display, and no mutations happen here.
export async function readAccountDeviceTrust({
  accountId,
  sessionId,
  signal,
  checkIdentity = ensureCurrentIdentity,
  readTrust = getDeviceTrust,
  listDevices = listCryptoDevices,
}) {
  const auth = { user: { id: accountId }, session: { id: sessionId } };
  signal?.throwIfAborted();
  await checkIdentity(auth);
  signal?.throwIfAborted();
  const trust = validateDeviceTrust(await readTrust(signal));
  const devices = await listDevices(signal);
  signal?.throwIfAborted();
  await checkIdentity(auth);
  signal?.throwIfAborted();
  if (
    devices.some((device) => device.matrixUserId !== '@' + accountId + ':parallax.invalid') ||
    [...trust.authorized, ...trust.requested].some(
      (id) => !devices.some((device) => device.deviceId === id && device.status === 'pending'),
    )
  )
    throw directoryError();
  return { trust, devices };
}

function eligible(trust, actorId, action, targetId) {
  const same = actorId === targetId;
  if (action === 'bootstrap') return same && trust.state === 'bootstrap-required';
  if (trust.state !== 'initialized') return false;
  if (action === 'request')
    return same && !trust.authorized.includes(actorId) && !trust.requested.includes(actorId);
  if (action === 'approve')
    return !same && trust.authorized.includes(actorId) && trust.requested.includes(targetId);
  if (action === 'retire') return !same && trust.authorized.includes(actorId);
  return false;
}

function expectedCommit(previous, action, actorId, targetId, result) {
  const authorized =
    action === 'retire'
      ? previous.authorized.filter((id) => id !== targetId)
      : action === 'request'
        ? previous.authorized
        : [...previous.authorized, targetId];
  const root =
    action === 'retire' && previous.rootDeviceId === targetId
      ? actorId
      : (previous.rootDeviceId ?? targetId);
  const requested =
    action === 'request'
      ? [...previous.requested, targetId]
      : previous.requested.filter((id) => id !== targetId);
  return (
    result.state === 'initialized' &&
    result.revision === previous.revision + 1 &&
    result.rootDeviceId === root &&
    result.authorized.length === authorized.length &&
    authorized.every((id) => result.authorized.includes(id)) &&
    result.requested.length === requested.length &&
    requested.every((id) => result.requested.includes(id))
  );
}

// The caller supplies the existing engine's exclusive operation and signing
// functions. Never open another store or export a private signing key.
export function createAccountDeviceTrust({
  identity,
  sessionId,
  run,
  sign,
  fingerprint,
  checkIdentity = ensureCurrentIdentity,
  readTrust = getDeviceTrust,
  listDevices = listCryptoDevices,
  challenge = requestDeviceTrustChallenge,
  commit = commitDeviceTrust,
}) {
  const { accountId, deviceId } = identity;
  const auth = { user: { id: accountId }, session: { id: sessionId } };
  const read = (signal) =>
    readAccountDeviceTrust({
      accountId,
      sessionId,
      signal,
      checkIdentity,
      readTrust,
      listDevices,
    });
  return {
    signMigrationProof({ challenge, username, confirmation, signal: externalSignal }) {
      return run(async (signal) => {
        if (
          confirmation !== 'MIGRATE' ||
          !validDeviceMigrationChallenge(challenge) ||
          challenge.accountId !== accountId ||
          challenge.deviceId !== deviceId ||
          challenge.username !== username
        )
          throw new Error(
            'Migration challenge is invalid, expired or intended for a different account or device.',
          );
        const reviewed = Object.freeze({ ...challenge });
        const { trust, devices } = await read(signal);
        const actor = matchingLocalDevice(identity, devices);
        if (trust.state !== 'migration-required' || !actor)
          throw new Error('Only an existing active legacy device can sign migration proof.');
        const expected = await fingerprint({
          accountId,
          deviceId,
          signingKey: actor.keys.ed25519,
          agreementKey: actor.keys.curve25519,
        });
        signal.throwIfAborted();
        if (expected !== reviewed.fingerprint)
          throw new Error('Migration fingerprint mismatch. Do not sign this challenge.');
        // Construct the canonical, domain-separated message locally. Never
        // sign arbitrary challenge text or export the signing key.
        if (!validDeviceMigrationChallenge(reviewed))
          throw new Error('Migration challenge expired.');
        const signature = await sign(deviceMigrationSignatureMessage(reviewed));
        const fresh = await read(signal);
        signal.throwIfAborted();
        if (
          fresh.trust.state !== 'migration-required' ||
          !matchingLocalDevice(identity, fresh.devices) ||
          !validDeviceMigrationChallenge(reviewed)
        )
          throw new Error('Migration eligibility changed. Request a fresh challenge.');
        return signature;
      }, externalSignal);
    },
    authorize({
      action,
      targetDeviceId = deviceId,
      confirmation,
      targetKeys,
      signal: externalSignal,
    }) {
      return run(async (signal) => {
        const { trust, devices } = await read(signal);
        const actor = matchingLocalDevice(identity, devices);
        const target = devices.find(
          (device) => device.deviceId === targetDeviceId && device.status === 'pending',
        );
        if (!actor || !target) throw directoryError();
        if (!eligible(trust, deviceId, action, targetDeviceId))
          throw new Error(
            'This authorization action is no longer available. Refresh the device list.',
          );
        if (
          action === 'retire' &&
          (confirmation !== 'RETIRE' ||
            targetKeys?.ed25519 !== target.keys.ed25519 ||
            targetKeys?.curve25519 !== target.keys.curve25519)
        )
          throw new Error(
            'Retirement confirmation or device keys do not match. Review the device again.',
          );
        const expected = await fingerprint({
          accountId,
          deviceId: target.deviceId,
          signingKey: target.keys.ed25519,
          agreementKey: target.keys.curve25519,
        });
        signal.throwIfAborted();
        if (!HEX.test(expected)) throw directoryError();
        if (action === 'approve') {
          const entered =
            typeof confirmation === 'string'
              ? confirmation.replace(/[\s-]/g, '').toUpperCase()
              : '';
          if (!HEX.test(entered) || entered !== expected)
            throw new Error('Fingerprint mismatch. Do not approve this device.');
        }
        const fields = { sessionId, action, deviceId, targetDeviceId, fingerprint: expected };
        const proof = await challenge(fields, signal);
        signal.throwIfAborted();
        if (proof.revision !== trust.revision)
          throw new Error('Device authorization changed. Refresh the device list and try again.');
        // The nonce is the only server-generated content we sign. All scope
        // and target fields are constructed from the verified local context.
        const message = deviceTrustSignatureMessage({
          accountId,
          deviceId,
          sessionId,
          nonce: proof.nonce,
          fallbackId: deviceTrustBinding({
            action,
            revision: trust.revision,
            targetDeviceId,
            fingerprint: expected,
          }),
        });
        const signature = await sign(message);
        await checkIdentity(auth);
        signal.throwIfAborted();
        const result = validateDeviceTrust(
          await commit(fields, { nonce: proof.nonce, signature }, signal),
        );
        signal.throwIfAborted();
        await checkIdentity(auth);
        signal.throwIfAborted();
        if (!expectedCommit(trust, action, deviceId, targetDeviceId, result))
          throw new Error('Authorization result could not be confirmed. Refresh the device list.');
        if (action === 'retire') {
          const confirmed = await read(signal);
          const tombstone = confirmed.devices.find((device) => device.deviceId === targetDeviceId);
          if (
            confirmed.trust.revision < result.revision ||
            !tombstone ||
            tombstone.status !== 'retired' ||
            tombstone.keys.ed25519 !== target.keys.ed25519 ||
            tombstone.keys.curve25519 !== target.keys.curve25519
          )
            throw new Error('Retirement could not be confirmed. Refresh the device list.');
        }
        return result;
      }, externalSignal);
    },
  };
}
