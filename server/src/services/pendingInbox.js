import {
  ACCOUNT_ID,
  DEVICE_ID,
  SIGNATURE,
  PENDING_SCAN_BATCH,
  matches,
  pendingInboxSignatureMessage,
} from '@parallax/shared';
import { verifyMaintenanceSignature } from '../security/deviceProof.js';
import { ApiError } from '../errors/ApiError.js';

// A bounded page of conversation IDs, not envelopes or plaintext.
// The cursor advances past the last conversation even if its messages are
// unverified or cannot be decrypted, so another chat cannot be starved.
export function createPendingInbox({ deviceModel, messageModel, resolveOwned, authorization }) {
  return async function pending({ accountId, sessionId, body }) {
    const { deviceId, issuedAt, after, signature } = body;
    if (
      !matches(DEVICE_ID, deviceId) ||
      (after !== null && !matches(ACCOUNT_ID, after)) ||
      !Number.isSafeInteger(issuedAt) ||
      Math.abs(Date.now() - issuedAt) > 120000 ||
      !matches(SIGNATURE, signature)
    )
      throw new ApiError(400, 'INVALID_MESSAGE', 'The pending inbox request is invalid.');

    const device = await deviceModel
      .findOne({ userId: accountId, deviceId, status: 'pending' })
      .select('signingKey agreementKey')
      .lean();
    if (!device)
      throw new ApiError(404, 'CRYPTO_DEVICE_NOT_FOUND', 'This encryption device is unavailable.');
    verifyMaintenanceSignature({
      signingKey: device.signingKey,
      signature,
      message: pendingInboxSignatureMessage({ accountId, sessionId, deviceId, issuedAt, after }),
    });
    await authorization?.assertSource(accountId, deviceId, device);
    const filter = {
      recipientAccountId: accountId,
      targets: {
        $elemMatch: {
          deviceId,
          signingKey: device.signingKey,
          agreementKey: device.agreementKey,
          receivedAt: null,
        },
      },
    };
    if (after !== null) filter.conversationId = { $gt: after };
    const records = await messageModel
      .find(filter)
      .select(
        authorization?.enabled ? 'conversationId senderAccountId senderDeviceId' : 'conversationId',
      )
      .sort({ conversationId: 1 })
      .limit(PENDING_SCAN_BATCH + 1)
      .lean();
    const page = records.slice(0, PENDING_SCAN_BATCH);
    const eligible = authorization?.enabled ? await authorization.filterPendingSenders(page) : page;
    const ids = [...new Set(eligible.map((record) => String(record.conversationId)))];
    const conversations = await resolveOwned({ accountId, ids });
    await authorization?.assertSource(accountId, deviceId, device);
    return {
      conversations,
      nextCursor: records.length > PENDING_SCAN_BATCH ? String(page.at(-1).conversationId) : null,
    };
  };
}
