import { randomBytes } from 'node:crypto';
import {
  DEVICE_MIGRATION_TTL_MS,
  validDeviceMigrationChallenge,
  deviceMigrationSignatureMessage,
} from '@parallax/shared';
import { ApiError } from '../errors/ApiError.js';
import { isCanonicalRegistrableUsername } from '../security/usernamePolicy.js';
import { verifyMaintenanceSignature } from '../security/deviceProof.js';
import {
  checkDeviceTrust,
  publicDeviceTrust,
  TRUST_DEVICE_ID,
  TRUST_FINGERPRINT,
} from '../security/deviceTrustPolicy.js';
import { trustFingerprint } from './deviceTrustService.js';

function denied() {
  return new ApiError(
    409,
    'CRYPTO_MIGRATION_DENIED',
    'The account, selected device or migration challenge is no longer eligible.',
  );
}
function mismatch() {
  return new ApiError(
    409,
    'CRYPTO_TRUST_FINGERPRINT_MISMATCH',
    'The independently supplied fingerprint does not match the registered device.',
  );
}

// No HTTP route uses this service. The CLI holds the challenge in memory;
// applying it requires a deliberate offline operator action.
export function createOfflineDeviceMigration({
  userModel,
  deviceModel,
  database,
  now = Date.now,
  runTransaction = (work) =>
    userModel.db.transaction(work, {
      readConcern: { level: 'snapshot' },
      writeConcern: { w: 'majority' },
    }),
}) {
  let issued = null;
  let prepared = false;

  async function context({ username, deviceId, fingerprint, accountId }, session) {
    if (
      !isCanonicalRegistrableUsername(username) ||
      typeof deviceId !== 'string' ||
      !TRUST_DEVICE_ID.test(deviceId) ||
      typeof fingerprint !== 'string' ||
      !TRUST_FINGERPRINT.test(fingerprint)
    )
      throw denied();

    const userQuery = userModel.findOne({ username, status: 'active' }).select('+deviceTrust');
    if (session) userQuery.session(session);
    const user = await userQuery.lean();
    if (
      !user ||
      checkDeviceTrust(user.deviceTrust) !== null ||
      (accountId !== undefined && String(user._id) !== accountId)
    )
      throw denied();
    const id = String(user._id);
    const deviceQuery = deviceModel
      .findOne({
        userId: id,
        deviceId,
        status: 'pending',
      })
      .select('deviceId matrixUserId signingKey agreementKey');
    if (session) deviceQuery.session(session);
    const device = await deviceQuery.lean();
    if (!device || device.matrixUserId !== '@' + id + ':parallax.invalid') throw denied();
    if (trustFingerprint(id, device) !== fingerprint) throw mismatch();
    return { accountId: id, device };
  }

  return {
    async prepare({ username, deviceId, fingerprint }) {
      if (prepared) throw denied();
      prepared = true;
      const { accountId } = await context({ username, deviceId, fingerprint });
      const issuedAt = now();
      const challenge = {
        version: 1,
        database,
        accountId,
        username,
        deviceId,
        fingerprint,
        nonce: randomBytes(32).toString('base64url'),
        issuedAt,
        expiresAt: issuedAt + DEVICE_MIGRATION_TTL_MS,
      };
      if (!validDeviceMigrationChallenge(challenge, issuedAt)) throw denied();
      issued = Object.freeze(challenge);
      return { ...challenge };
    },
    async apply({ signature, confirmation }) {
      const challenge = issued;
      if (
        !challenge ||
        !validDeviceMigrationChallenge(challenge, now()) ||
        confirmation !== 'MIGRATE ' + database + '/' + challenge.username
      )
        throw denied();
      // Burn the in-memory challenge before any asynchronous work. A failed
      // or ambiguous attempt needs a new CLI invocation and a fresh proof.
      issued = null;
      const before = await context(challenge);
      verifyMaintenanceSignature({
        signingKey: before.device.signingKey,
        signature,
        message: deviceMigrationSignatureMessage(challenge),
      });
      return runTransaction(async (session) => {
        if (!validDeviceMigrationChallenge(challenge, now())) throw denied();
        const fresh = await context(challenge, session);
        if (
          fresh.device.signingKey !== before.device.signingKey ||
          fresh.device.agreementKey !== before.device.agreementKey
        )
          throw denied();
        const next = {
          version: 1,
          revision: 1,
          rootDeviceId: challenge.deviceId,
          authorized: [challenge.deviceId],
          requested: [],
        };
        const result = await userModel.updateOne(
          {
            _id: challenge.accountId,
            username: challenge.username,
            status: 'active',
            deviceTrust: { $exists: false },
          },
          { $set: { deviceTrust: next } },
          { session, runValidators: true },
        );
        if (result.acknowledged !== true || result.matchedCount !== 1 || result.modifiedCount !== 1)
          throw denied();
        return publicDeviceTrust(next);
      });
    },
  };
}
