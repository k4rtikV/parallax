import { createHash } from 'node:crypto';
import {
  ACCOUNT_ID,
  DEVICE_ID,
  MESSAGE_ID,
  PUBLIC_KEY,
  SIGNATURE,
  MESSAGE_MAX_TARGETS,
  INBOX_BATCH,
  exactFields,
  matches,
  parseCiphertext,
  envelopeSignatureMessage,
  inboxSignatureMessage,
} from '@parallax/shared';
import { getConversationDevices } from './conversationService.js';
import { verifyMaintenanceSignature } from '../security/deviceProof.js';
import { ApiError } from '../errors/ApiError.js';

function invalid() {
  return new ApiError(400, 'INVALID_MESSAGE', 'The encrypted message request is invalid.');
}
function unavailable() {
  return new ApiError(404, 'CRYPTO_DEVICE_NOT_FOUND', 'This encryption device is unavailable.');
}
function changed() {
  return new ApiError(
    409,
    'CRYPTO_PEER_KEYS_CHANGED',
    'The peer device keys have changed or the device is unavailable.',
  );
}
function conflict() {
  return new ApiError(
    409,
    'MESSAGE_ID_CONFLICT',
    'The message identifier is already associated with different ciphertext.',
  );
}

export function createEncryptedMessageService(models, { onStored = () => {} } = {}) {
  function signalStored(identity) {
    // A notification failure cannot change the outcome of a durable send.
    try {
      onStored({
        recipientAccountId: identity.recipientAccountId,
        conversationId: identity.conversationId,
      });
    } catch {
      // The receiver will recover through its normal inbox polling.
    }
  }

  async function context({ accountId, conversationId, deviceId }) {
    if (!matches(ACCOUNT_ID, conversationId) || !matches(DEVICE_ID, deviceId)) throw invalid();
    const directory = await getConversationDevices({ accountId, conversationId, ...models });
    const source = await models.deviceModel
      .findOne({ userId: accountId, deviceId, status: 'pending' })
      .select('signingKey agreementKey')
      .lean();
    if (!source) throw unavailable();
    return { peerId: directory.conversation.peer.id, directory: directory.devices, source };
  }

  async function send({ accountId, conversationId, body }) {
    const { deviceId, messageId, targets } = body;
    if (
      !matches(MESSAGE_ID, messageId) ||
      !Array.isArray(targets) ||
      targets.length < 1 ||
      targets.length > MESSAGE_MAX_TARGETS
    )
      throw invalid();
    const { peerId, directory, source } = await context({ accountId, conversationId, deviceId });
    const identity = {
      conversationId,
      senderAccountId: accountId,
      senderDeviceId: deviceId,
      recipientAccountId: peerId,
      messageId,
    };
    const seen = new Set();
    const checked = targets
      .map((target) => {
        if (
          !exactFields(target, [
            'deviceId',
            'signingKey',
            'agreementKey',
            'ciphertext',
            'signature',
          ]) ||
          !matches(DEVICE_ID, target.deviceId) ||
          seen.has(target.deviceId) ||
          !matches(PUBLIC_KEY, target.signingKey) ||
          !matches(PUBLIC_KEY, target.agreementKey) ||
          !matches(SIGNATURE, target.signature)
        )
          throw invalid();
        seen.add(target.deviceId);
        try {
          parseCiphertext(target.ciphertext, source.agreementKey, target.agreementKey);
        } catch {
          throw invalid();
        }
        verifyMaintenanceSignature({
          signingKey: source.signingKey,
          signature: target.signature,
          message: envelopeSignatureMessage({ ...identity, target }),
        });
        return {
          deviceId: target.deviceId,
          signingKey: target.signingKey,
          agreementKey: target.agreementKey,
          ciphertext: target.ciphertext,
          signature: target.signature,
        };
      })
      .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
    const digest = createHash('sha256').update(JSON.stringify(checked)).digest('hex');
    const filter = {
      conversationId,
      senderAccountId: accountId,
      senderDeviceId: deviceId,
      messageId,
    };
    await models.authorization?.assertSource(accountId, deviceId, source);
    const existing = await models.messageModel.findOne(filter).lean();
    if (existing) {
      if (existing.digest !== digest) throw conflict();
      return { messageId, createdAt: existing.createdAt };
    }
    for (const target of checked) {
      const peer = directory.find((x) => x.device_id === target.deviceId);
      if (
        !peer ||
        peer.keys['ed25519:' + target.deviceId] !== target.signingKey ||
        peer.keys['curve25519:' + target.deviceId] !== target.agreementKey
      )
        throw changed();
    }
    if (models.authorization?.enabled) {
      const active = await models.authorization.activeAuthorizedIds(
        peerId,
        checked.map((target) => target.deviceId),
      );
      if (checked.some((target) => !active.has(target.deviceId))) throw changed();
      await models.authorization.assertSource(accountId, deviceId, source);
    }
    try {
      const result = await models.messageModel.create({ ...identity, digest, targets: checked });
      signalStored(identity);
      return { messageId, createdAt: result.createdAt };
    } catch (error) {
      if (error.code !== 11000) throw error;
      const recorded = await models.messageModel.findOne(filter).lean();
      if (!recorded || recorded.digest !== digest) throw conflict();
      return { messageId, createdAt: recorded.createdAt };
    }
  }

  async function inboxContext({
    accountId,
    sessionId,
    conversationId,
    body,
    action,
    values,
    pattern,
    max,
  }) {
    if (
      !Array.isArray(values) ||
      values.length < 1 ||
      values.length > max ||
      new Set(values).size !== values.length ||
      values.some((x) => !matches(pattern, x)) ||
      !Number.isSafeInteger(body.issuedAt) ||
      Math.abs(Date.now() - body.issuedAt) > 120000 ||
      !matches(SIGNATURE, body.signature)
    )
      throw invalid();
    const { peerId, directory, source } = await context({
      accountId,
      conversationId,
      deviceId: body.deviceId,
    });
    verifyMaintenanceSignature({
      signingKey: source.signingKey,
      signature: body.signature,
      message: inboxSignatureMessage({
        action,
        accountId,
        deviceId: body.deviceId,
        sessionId,
        conversationId,
        issuedAt: body.issuedAt,
        values,
      }),
    });
    await models.authorization?.assertSource(accountId, body.deviceId, source);
    return { peerId, directory, source };
  }

  async function inbox(args) {
    const { accountId, conversationId, body } = args;
    const { peerId, directory, source } = await inboxContext({
      ...args,
      action: 'read',
      values: body.senderDeviceIds,
      pattern: DEVICE_ID,
      max: MESSAGE_MAX_TARGETS,
    });
    const allowed = body.senderDeviceIds.filter((id) =>
      directory.some((device) => device.device_id === id),
    );
    if (allowed.length === 0) return { messages: [] };
    const records = await models.messageModel
      .find({
        conversationId,
        recipientAccountId: accountId,
        senderAccountId: peerId,
        senderDeviceId: { $in: allowed },
        targets: {
          $elemMatch: {
            deviceId: body.deviceId,
            signingKey: source.signingKey,
            agreementKey: source.agreementKey,
            receivedAt: null,
          },
        },
      })
      .sort({ _id: 1 })
      .limit(INBOX_BATCH)
      .lean();
    const active = models.authorization?.enabled
      ? await models.authorization.activeAuthorizedIds(peerId, allowed)
      : new Set(allowed);
    await models.authorization?.assertSource(accountId, body.deviceId, source);
    const messages = records
      .filter((record) => !models.authorization?.enabled || active.has(record.senderDeviceId))
      .map((record) => {
        const target = record.targets.find((x) => x.deviceId === body.deviceId);
        if (
          !target ||
          target.signingKey !== source.signingKey ||
          target.agreementKey !== source.agreementKey ||
          target.receivedAt
        )
          throw unavailable();
        return {
          id: String(record._id),
          conversationId: String(record.conversationId),
          senderAccountId: String(record.senderAccountId),
          senderDeviceId: record.senderDeviceId,
          recipientAccountId: String(record.recipientAccountId),
          messageId: record.messageId,
          createdAt: record.createdAt,
          target: {
            deviceId: target.deviceId,
            signingKey: target.signingKey,
            agreementKey: target.agreementKey,
            ciphertext: target.ciphertext,
            signature: target.signature,
          },
        };
      });
    return { messages };
  }

  async function acknowledge(args) {
    const { accountId, conversationId, body } = args;
    const { peerId, source } = await inboxContext({
      ...args,
      action: 'ack',
      values: body.ids,
      pattern: ACCOUNT_ID,
      max: INBOX_BATCH,
    });
    await models.authorization?.assertSource(accountId, body.deviceId, source);
    await models.messageModel.updateMany(
      {
        _id: { $in: body.ids },
        conversationId,
        recipientAccountId: accountId,
        senderAccountId: peerId,
        targets: {
          $elemMatch: {
            deviceId: body.deviceId,
            signingKey: source.signingKey,
            agreementKey: source.agreementKey,
            receivedAt: null,
          },
        },
      },
      { $set: { 'targets.$[target].receivedAt': new Date() } },
      {
        arrayFilters: [
          {
            'target.deviceId': body.deviceId,
            'target.signingKey': source.signingKey,
            'target.agreementKey': source.agreementKey,
            'target.receivedAt': null,
          },
        ],
        runValidators: true,
      },
    );
    return { acknowledged: true };
  }
  return { send, inbox, acknowledge };
}
