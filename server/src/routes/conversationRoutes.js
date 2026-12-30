import express from 'express';
import { rateLimit } from 'express-rate-limit';

import { getConversationModel } from '../models/Conversation.js';
import { getEncryptedMessageModel } from '../models/EncryptedMessage.js';
import { createEncryptedMessageService } from '../services/encryptedMessageService.js';
import { getCryptoDeviceModel } from '../models/CryptoDevice.js';
import { getSessionModel } from '../models/Session.js';
import { createPendingInbox } from '../services/pendingInbox.js';
import { createRealtimeInbox } from '../services/realtimeInbox.js';
import { createRequireAuth, requireDevelopmentRead } from '../middleware/requireAuth.js';
import { requireDevelopmentOrigin, requireJson } from '../middleware/authSecurity.js';
import { ApiError, sendApiError } from '../errors/ApiError.js';
import {
  DEVICE_ID,
  SIGNATURE,
  matches,
  exactFields,
  inboxEventsSignatureMessage,
} from '@parallax/shared';
import { verifyMaintenanceSignature } from '../security/deviceProof.js';
import { createDeviceAuthorization, unauthorizedDevice } from '../services/deviceAuthorization.js';
import { createConversationKeyClaimService } from '../services/conversationKeyClaim.js';
import {
  openDirectConversation,
  listDirectConversations,
  getConversationDevices,
  resolveOwnedConversations,
  isAccountOrConversationId,
} from '../services/conversationService.js';

function requireFields(req, fields) {
  const body = req.body;
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    Object.keys(body).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(body, field))
  ) {
    throw new ApiError(400, 'INVALID_CONVERSATION_REQUEST', 'The conversation request is invalid.');
  }
  if (body.sessionId !== req.auth.sessionId) {
    throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
  }
}

function limiter(windowMs, limit) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    passOnStoreError: false,
    keyGenerator: (req) => req.auth.userId,
    handler: (_req, res) =>
      sendApiError(
        res,
        429,
        'CONVERSATION_RATE_LIMITED',
        'Too many conversation requests. Try again later.',
      ),
  });
}

export function createConversationRouter({
  userModel,
  databaseConnected,
  sessionModel = getSessionModel(userModel.db),
  conversationModel = getConversationModel(userModel.db),
  deviceModel = getCryptoDeviceModel(userModel.db),
  messageModel = getEncryptedMessageModel(userModel.db),
  realtime = createRealtimeInbox(),
  enforcement = false,
}) {
  const router = express.Router();
  const auth = createRequireAuth({
    userModel,
    sessionModel,
    databaseConnected,
    renewActivity: false,
  });
  const parser = express.json({ limit: '4kb', strict: true, inflate: false });
  const boundary = [requireDevelopmentOrigin, auth, requireJson, parser];
  const readLimit = limiter(60_000, 60);
  const openLimit = limiter(15 * 60_000, 30);
  const authorization = createDeviceAuthorization({ userModel, deviceModel, enabled: enforcement });
  const models = { userModel, conversationModel, deviceModel, authorization };
  const keyClaims = createConversationKeyClaimService(models);
  const challengeLimit = limiter(15 * 60_000, 30);
  const claimLimit = limiter(15 * 60_000, 20);

  router.post('/open', ...boundary, openLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'peerId']);
    const conversation = await openDirectConversation({
      accountId: req.auth.userId,
      peerId: req.body.peerId,
      ...models,
    });
    return res.json({ sessionId: req.auth.sessionId, conversation });
  });

  router.post('/list', ...boundary, readLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'after']);
    if (req.body.after !== null && !isAccountOrConversationId(req.body.after)) {
      throw new ApiError(
        400,
        'INVALID_CONVERSATION_REQUEST',
        'The conversation cursor is invalid.',
      );
    }
    const page = await listDirectConversations({
      accountId: req.auth.userId,
      after: req.body.after,
      ...models,
    });
    return res.json({ sessionId: req.auth.sessionId, ...page });
  });

  router.post('/:conversationId/devices', ...boundary, readLimit, async (req, res) => {
    requireFields(req, ['sessionId']);
    if (!isAccountOrConversationId(req.params.conversationId)) {
      throw new ApiError(
        400,
        'INVALID_CONVERSATION_REQUEST',
        'The conversation identifier is invalid.',
      );
    }
    const response = await getConversationDevices({
      accountId: req.auth.userId,
      conversationId: req.params.conversationId,
      ...models,
    });
    return res.json({ sessionId: req.auth.sessionId, ...response });
  });

  const claimFields = [
    'sessionId',
    'sourceDeviceId',
    'targetDeviceId',
    'signingKey',
    'agreementKey',
  ];
  function claimArgs(req) {
    if (!isAccountOrConversationId(req.params.conversationId)) {
      throw new ApiError(
        400,
        'INVALID_CONVERSATION_REQUEST',
        'The conversation identifier is invalid.',
      );
    }
    return {
      accountId: req.auth.userId,
      sessionId: req.auth.sessionId,
      conversationId: req.params.conversationId,
      body: req.body,
    };
  }

  router.post(
    '/:conversationId/key-claim/challenge',
    ...boundary,
    challengeLimit,
    async (req, res) => {
      requireFields(req, claimFields);
      return res.json({
        sessionId: req.auth.sessionId,
        ...(await keyClaims.challenge(claimArgs(req))),
      });
    },
  );
  router.post('/:conversationId/key-claim', ...boundary, claimLimit, async (req, res) => {
    requireFields(req, [...claimFields, 'nonce', 'signature']);
    return res.json({ sessionId: req.auth.sessionId, ...(await keyClaims.claim(claimArgs(req))) });
  });

  const streamLimit = limiter(60_000, 12);

  async function streamDevice(req, conversationId) {
    if (!enforcement) return null;
    const { deviceId, issuedAt, signature } = req.query;
    if (
      !exactFields(req.query, ['sessionId', 'deviceId', 'issuedAt', 'signature']) ||
      !matches(DEVICE_ID, deviceId) ||
      !matches(SIGNATURE, signature) ||
      typeof issuedAt !== 'string' ||
      !/^\d{13}$/.test(issuedAt) ||
      Math.abs(Date.now() - Number(issuedAt)) > 120000
    )
      throw unauthorizedDevice();
    const { userId: accountId, sessionId } = req.auth;
    const device = await deviceModel
      .findOne({ userId: accountId, deviceId, status: 'pending' })
      .select('signingKey agreementKey')
      .lean();
    if (!device) throw unauthorizedDevice();
    verifyMaintenanceSignature({
      signingKey: device.signingKey,
      signature,
      message: inboxEventsSignatureMessage({
        accountId,
        deviceId,
        sessionId,
        conversationId,
        issuedAt: Number(issuedAt),
      }),
    });
    await authorization.assertSource(accountId, deviceId, device);
    return { deviceId, device };
  }

  router.get('/events', requireDevelopmentRead, auth, streamLimit, async (req, res) => {
    if (req.query.sessionId !== req.auth.sessionId)
      throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
    const { userId: accountId, sessionId, expiresAt, absoluteExpiresAt } = req.auth;
    const stream = await streamDevice(req, null);
    const accepted = realtime.subscribe({
      accountId,
      conversationId: null,
      res,
      expiresAt: Math.min(expiresAt.getTime(), absoluteExpiresAt.getTime()),
      authorize: async () => {
        await auth(req, res, () => {});
        if (req.auth.userId !== accountId || req.auth.sessionId !== sessionId) return false;
        if (stream) await authorization.assertSource(accountId, stream.deviceId, stream.device);
        return true;
      },
    });
    if (!accepted) {
      res.set('Retry-After', '15');
      return sendApiError(res, 429, 'CONVERSATION_RATE_LIMITED', 'Too many live connections.');
    }
  });

  const pendingInbox = createPendingInbox({
    deviceModel,
    messageModel,
    authorization,
    resolveOwned: (args) => resolveOwnedConversations({ ...args, ...models }),
  });
  const pendingLimit = limiter(60_000, 30);
  router.post('/pending-inbox', ...boundary, pendingLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'deviceId', 'issuedAt', 'after', 'signature']);
    const page = await pendingInbox({
      accountId: req.auth.userId,
      sessionId: req.auth.sessionId,
      body: req.body,
    });
    return res.json({ sessionId: req.auth.sessionId, ...page });
  });

  router.get(
    '/:conversationId/events',
    requireDevelopmentRead,
    auth,
    streamLimit,
    async (req, res) => {
      const { conversationId } = req.params;
      if (!isAccountOrConversationId(conversationId))
        throw new ApiError(
          400,
          'INVALID_CONVERSATION_REQUEST',
          'The conversation identifier is invalid.',
        );
      if (req.query.sessionId !== req.auth.sessionId)
        throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
      const { userId: accountId, sessionId, expiresAt, absoluteExpiresAt } = req.auth;
      const membership = await conversationModel
        .findOne({
          _id: conversationId,
          $or: [{ participantA: accountId }, { participantB: accountId }],
        })
        .lean();
      if (!membership)
        throw new ApiError(
          404,
          'CONVERSATION_NOT_FOUND',
          'The requested conversation is unavailable.',
        );

      const stream = await streamDevice(req, conversationId);
      const accepted = realtime.subscribe({
        accountId,
        conversationId,
        res,
        expiresAt: Math.min(expiresAt.getTime(), absoluteExpiresAt.getTime()),
        authorize: async () => {
          // Reuse the live, non-renewing checks in the signed inbox boundary.
          await auth(req, res, () => {});
          if (req.auth.userId !== accountId || req.auth.sessionId !== sessionId) return false;
          if (stream) await authorization.assertSource(accountId, stream.deviceId, stream.device);
          return true;
        },
      });
      if (!accepted) {
        res.set('Retry-After', '15');
        return sendApiError(res, 429, 'CONVERSATION_RATE_LIMITED', 'Too many live connections.');
      }
    },
  );

  const messages = createEncryptedMessageService(
    { ...models, messageModel },
    { onStored: realtime.publish },
  );
  const messageBoundary = [
    requireDevelopmentOrigin,
    auth,
    requireJson,
    express.json({ limit: '160kb', strict: true, inflate: false }),
  ];
  const sendLimit = limiter(60_000, 30);
  const inboxLimit = limiter(60_000, 60);
  const ackLimit = limiter(60_000, 60);
  router.post('/:conversationId/messages/send', ...messageBoundary, sendLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'deviceId', 'messageId', 'targets']);
    return res.json({ sessionId: req.auth.sessionId, ...(await messages.send(claimArgs(req))) });
  });
  router.post('/:conversationId/messages/inbox', ...boundary, inboxLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'deviceId', 'issuedAt', 'senderDeviceIds', 'signature']);
    return res.json({ sessionId: req.auth.sessionId, ...(await messages.inbox(claimArgs(req))) });
  });
  router.post('/:conversationId/messages/ack', ...boundary, ackLimit, async (req, res) => {
    requireFields(req, ['sessionId', 'deviceId', 'issuedAt', 'ids', 'signature']);
    return res.json({
      sessionId: req.auth.sessionId,
      ...(await messages.acknowledge(claimArgs(req))),
    });
  });
  return router;
}
