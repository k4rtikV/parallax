import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { requireDevelopmentOrigin, requireJson } from '../middleware/authSecurity.js';
import { requireDevelopmentRead } from '../middleware/requireAuth.js';
import { createDeviceTrustService } from '../services/deviceTrustService.js';
import { ApiError, sendApiError } from '../errors/ApiError.js';

const FIELDS = ['sessionId', 'action', 'deviceId', 'targetDeviceId', 'fingerprint'];

function checkBody(req, fields) {
  const body = req.body;
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    Object.keys(body).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(body, field))
  )
    throw new ApiError(
      400,
      'INVALID_CRYPTO_TRUST_REQUEST',
      'The device authorization request is invalid.',
    );
  if (body.sessionId !== req.auth.sessionId)
    throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
  return { accountId: req.auth.userId, sessionId: req.auth.sessionId, body };
}

export function createDeviceTrustRouter({
  requireAuth,
  userModel,
  deviceModel,
  enforcement = false,
}) {
  const router = express.Router();
  const service = createDeviceTrustService({ userModel, deviceModel });
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 40,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    passOnStoreError: false,
    keyGenerator: (req) => req.auth.userId,
    handler: (_req, res) =>
      sendApiError(res, 429, 'CRYPTO_RATE_LIMITED', 'Too many device authorization requests.'),
  });
  const writeBoundary = [
    requireDevelopmentOrigin,
    requireAuth,
    limiter,
    requireJson,
    express.json({ limit: '4kb', strict: true, inflate: false }),
  ];

  router.get('/device-trust', requireDevelopmentRead, requireAuth, async (req, res) =>
    res.json({
      ...(await service.state({ accountId: req.auth.userId })),
      ...(enforcement ? { enforced: true } : {}),
    }),
  );
  router.post('/device-trust/challenge', ...writeBoundary, async (req, res) =>
    res.json(await service.challenge(checkBody(req, FIELDS))),
  );
  router.post('/device-trust/commit', ...writeBoundary, async (req, res) =>
    res.json(await service.commit(checkBody(req, [...FIELDS, 'nonce', 'signature']))),
  );
  return router;
}
