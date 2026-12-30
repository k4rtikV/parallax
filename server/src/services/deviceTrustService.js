import { createHash } from 'node:crypto';
import {
  DEVICE_FINGERPRINT_DOMAIN,
  DEVICE_TRUST_ACTIONS,
  deviceTrustBinding,
  deviceTrustSignatureMessage,
} from '@parallax/shared';
import { createDeviceProofStore } from '../security/deviceProof.js';
import {
  TRUST_DEVICE_ID,
  TRUST_FINGERPRINT,
  checkDeviceTrust,
  publicDeviceTrust,
  validDeviceTrust,
} from '../security/deviceTrustPolicy.js';
import { ApiError } from '../errors/ApiError.js';

function invalid() {
  return new ApiError(
    400,
    'INVALID_CRYPTO_TRUST_REQUEST',
    'The device authorization request is invalid.',
  );
}
function forbidden() {
  return new ApiError(
    403,
    'CRYPTO_TRUST_DENIED',
    'This device cannot perform that authorization action.',
  );
}
function changed() {
  return new ApiError(
    409,
    'CRYPTO_TRUST_CHANGED',
    'Device authorization changed. Request a new challenge.',
  );
}

export async function readDeviceTrust({ accountId, userModel, session }) {
  const query = userModel.findOne({ _id: accountId, status: 'active' }).select('+deviceTrust');
  if (session) query.session(session);
  const user = await query.lean();
  if (!user) throw new ApiError(401, 'AUTHENTICATION_REQUIRED', 'Please sign in to continue.');
  return checkDeviceTrust(user.deviceTrust);
}

// The password-only route is legacy-only. Every account with a trust ledger
// must use signed retirement, so retirement cannot bypass the ledger CAS.
// Offline migration is deliberately deferred.
export async function assertLegacyRetirementAllowed(args) {
  if ((await readDeviceTrust(args)) !== null)
    throw new ApiError(
      409,
      'CRYPTO_TRUST_RETIREMENT_REQUIRED',
      'Retire this device from another authorized encryption device.',
    );
}

export function trustFingerprint(accountId, record) {
  return createHash('sha256')
    .update(
      JSON.stringify([
        DEVICE_FINGERPRINT_DOMAIN,
        accountId,
        record.deviceId,
        record.signingKey,
        record.agreementKey,
      ]),
    )
    .digest('hex')
    .toUpperCase();
}

function validateAction(body) {
  if (
    !DEVICE_TRUST_ACTIONS.includes(body.action) ||
    typeof body.deviceId !== 'string' ||
    !TRUST_DEVICE_ID.test(body.deviceId) ||
    typeof body.targetDeviceId !== 'string' ||
    !TRUST_DEVICE_ID.test(body.targetDeviceId) ||
    typeof body.fingerprint !== 'string' ||
    !TRUST_FINGERPRINT.test(body.fingerprint)
  )
    throw invalid();
}

function nextTrust(ledger, action, actor, target) {
  if (ledger.revision >= Number.MAX_SAFE_INTEGER) throw changed();
  const result = {
    ...ledger,
    revision: ledger.revision + 1,
    authorized: [...ledger.authorized],
    requested: [...ledger.requested],
  };
  if (action === 'bootstrap') {
    // Slot 0 is never reused. Only accounts explicitly provisioned at signup
    // can bootstrap, once, using the original first registered device.
    if (ledger.rootDeviceId !== null || actor.deviceId !== target.deviceId || actor.slot !== 0)
      throw forbidden();
    result.rootDeviceId = actor.deviceId;
    result.authorized.push(actor.deviceId);
  } else if (action === 'request') {
    if (
      ledger.rootDeviceId === null ||
      actor.deviceId !== target.deviceId ||
      ledger.authorized.includes(actor.deviceId) ||
      ledger.requested.includes(actor.deviceId)
    )
      throw forbidden();
    result.requested.push(actor.deviceId);
  } else if (action === 'approve') {
    if (
      ledger.rootDeviceId === null ||
      actor.deviceId === target.deviceId ||
      !ledger.authorized.includes(actor.deviceId) ||
      !ledger.requested.includes(target.deviceId) ||
      ledger.authorized.includes(target.deviceId)
    )
      throw forbidden();
    result.requested = result.requested.filter((id) => id !== target.deviceId);
    result.authorized.push(target.deviceId);
  } else if (action === 'retire') {
    // Require another already authorized, active device. The signer survives
    // retirement; a last-authorized-device or self-retirement is impossible.
    if (
      ledger.rootDeviceId === null ||
      actor.deviceId === target.deviceId ||
      !ledger.authorized.includes(actor.deviceId)
    )
      throw forbidden();
    result.authorized = result.authorized.filter((id) => id !== target.deviceId);
    result.requested = result.requested.filter((id) => id !== target.deviceId);
    if (result.authorized.length === 0) throw forbidden();
    // The root is a current ledger anchor, not an elevated privilege.
    // Never reopen bootstrap or grant an unapproved device a root.
    if (ledger.rootDeviceId === target.deviceId) result.rootDeviceId = actor.deviceId;
  } else {
    throw invalid();
  }
  if (!validDeviceTrust(result)) throw changed();
  return result;
}

export function createDeviceTrustService({
  userModel,
  deviceModel,
  now = Date.now,
  limit,
  // Atlas replica-set transaction: no standalone or two-write fallback.
  runRetirementTransaction = (work) =>
    userModel.db.transaction(work, {
      readConcern: { level: 'snapshot' },
      writeConcern: { w: 'majority' },
    }),
}) {
  const proofs = createDeviceProofStore({ now, limit, buildMessage: deviceTrustSignatureMessage });
  async function loadDevice(accountId, deviceId, session) {
    const query = deviceModel
      .findOne({ userId: accountId, deviceId, status: 'pending' })
      .select('deviceId slot signingKey agreementKey');
    if (session) query.session(session);
    const record = await query.lean();
    if (!record) throw forbidden();
    return record;
  }
  async function context({ accountId, sessionId, body }, session) {
    validateAction(body);
    const ledger = await readDeviceTrust({ accountId, userModel, session });
    if (ledger === null)
      throw new ApiError(
        409,
        'CRYPTO_TRUST_MIGRATION_REQUIRED',
        'This account requires explicit device authorization migration.',
      );
    const actor = await loadDevice(accountId, body.deviceId, session);
    const target =
      actor.deviceId === body.targetDeviceId
        ? actor
        : await loadDevice(accountId, body.targetDeviceId, session);
    if (trustFingerprint(accountId, target) !== body.fingerprint)
      throw new ApiError(
        409,
        'CRYPTO_TRUST_FINGERPRINT_MISMATCH',
        'The target device fingerprint does not match.',
      );
    const next = nextTrust(ledger, body.action, actor, target);
    const scope = { accountId, deviceId: actor.deviceId, sessionId };
    const binding = deviceTrustBinding({
      action: body.action,
      revision: ledger.revision,
      targetDeviceId: target.deviceId,
      fingerprint: body.fingerprint,
    });
    return { ledger, actor, target, scope, binding, next };
  }
  async function writeLedger({ ledger, scope, next }, session) {
    // Every action competes on the same signed ledger revision.
    const result = await userModel.updateOne(
      {
        _id: scope.accountId,
        status: 'active',
        'deviceTrust.version': 1,
        'deviceTrust.revision': ledger.revision,
      },
      { $set: { deviceTrust: next } },
      { runValidators: true, ...(session ? { session } : {}) },
    );
    if (result.acknowledged !== true || result.matchedCount !== 1 || result.modifiedCount !== 1)
      throw changed();
  }

  return {
    async state({ accountId }) {
      return publicDeviceTrust(await readDeviceTrust({ accountId, userModel }));
    },
    async challenge(args) {
      const { ledger, scope, binding } = await context(args);
      return { nonce: proofs.issue(scope, binding), revision: ledger.revision };
    },
    async commit(args) {
      const { nonce, signature } = args.body;
      if (
        typeof nonce !== 'string' ||
        !/^[A-Za-z0-9_-]{43}$/.test(nonce) ||
        typeof signature !== 'string' ||
        !/^[A-Za-z0-9+/]{86}$/.test(signature)
      )
        throw invalid();
      const { ledger, actor, scope, binding, next } = await context(args);
      const proof = proofs.consume({
        scope,
        nonce,
        upload: 'null',
        signature,
        signingKey: actor.signingKey,
      });
      if (proof.expectedFallbackId !== binding) throw changed();
      if (args.body.action === 'retire') {
        // Consume the proof once, outside the transaction callback. MongoDB
        // can retry that callback after a write conflict; each retry must
        // reproduce the already signed revision, actor and target binding.
        return runRetirementTransaction(async (session) => {
          const fresh = await context(args, session);
          if (
            fresh.binding !== binding ||
            fresh.actor.signingKey !== actor.signingKey ||
            fresh.actor.agreementKey !== actor.agreementKey
          )
            throw changed();
          await writeLedger(fresh, session);
          const retired = await deviceModel.updateOne(
            {
              userId: scope.accountId,
              deviceId: fresh.target.deviceId,
              status: 'pending',
              signingKey: fresh.target.signingKey,
              agreementKey: fresh.target.agreementKey,
            },
            { $set: { status: 'retired', retiredAt: new Date(now()) } },
            { session, runValidators: true },
          );
          if (
            retired.acknowledged !== true ||
            retired.matchedCount !== 1 ||
            retired.modifiedCount !== 1
          )
            throw changed();
          return publicDeviceTrust(fresh.next);
        });
      }
      await writeLedger({ ledger, scope, next });
      return publicDeviceTrust(next);
    },
  };
}
