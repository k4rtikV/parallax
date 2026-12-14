import express from 'express';

import { rateLimit } from 'express-rate-limit';

import { getCryptoDeviceModel } from '../models/CryptoDevice.js';

import { getSessionModel } from '../models/Session.js';

import { createRequireAuth, requireDevelopmentRead } from '../middleware/requireAuth.js';

import { requireDevelopmentOrigin, requireJson } from '../middleware/authSecurity.js';

import { registerCryptoDevice, listCryptoDevices } from '../services/cryptoDeviceService.js';

import { ApiError, sendApiError } from '../errors/ApiError.js';

const DEVICE_PATTERN = /^[A-F0-9]{32}$/;

export function createCryptoRouter({
  userModel,

  databaseConnected,

  sessionModel = getSessionModel(userModel.db),

  deviceModel = getCryptoDeviceModel(userModel.db),
}) {
  const router = express.Router();

  const requireAuth = createRequireAuth({
    userModel,
    sessionModel,
    databaseConnected,
  });

  const parseKeyUpload = express.json({
    limit: '128kb',
    strict: true,
    inflate: false,
  });

  /*
   * Development-only, in-memory rate limit.
   * Production-persistent throttling will
   * be required before public deployment.
   */

  const registrationLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,

    limit: 30,

    standardHeaders: 'draft-8',

    legacyHeaders: false,

    passOnStoreError: false,

    keyGenerator(req) {
      return req.auth.userId;
    },

    handler(_req, res) {
      return sendApiError(
        res,
        429,
        'CRYPTO_RATE_LIMITED',
        'Too many device registration requests.',
      );
    },
  });

  /* ======================================
     LIST OWNED CRYPTOGRAPHIC DEVICES
     ====================================== */

  router.get(
    '/devices',

    requireDevelopmentRead,

    requireAuth,

    async (req, res) => {
      const devices = await listCryptoDevices(req.auth.userId, deviceModel);

      return res.status(200).json({
        devices,
      });
    },
  );

  /* ======================================
     PUBLISH INITIAL SIGNED KEY BUNDLE
     ====================================== */

  router.put(
    '/devices/:deviceId',

    requireDevelopmentOrigin,

    requireAuth,

    registrationLimiter,

    requireJson,

    parseKeyUpload,

    async (req, res) => {
      const { deviceId } = req.params;

      if (!DEVICE_PATTERN.test(deviceId)) {
        throw new ApiError(
          400,
          'INVALID_CRYPTO_DEVICE_ID',
          'The cryptographic device identifier is invalid.',
        );
      }

      const body = req.body;

      if (
        !body ||
        Array.isArray(body) ||
        typeof body !== 'object' ||
        Object.keys(body).length !== 2 ||
        !Object.hasOwn(body, 'sessionId') ||
        !Object.hasOwn(body, 'keyUpload')
      ) {
        throw new ApiError(
          400,
          'INVALID_CRYPTO_KEY_BUNDLE',
          'The cryptographic key upload is invalid.',
        );
      }

      /*
       * Reject mutations originating from
       * a stale browser session.
       *
       * This session ID is not a credential.
       * Authentication still uses the
       * HttpOnly session cookie.
       */

      if (body.sessionId !== req.auth.sessionId) {
        throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
      }

      const result = await registerCryptoDevice({
        userId: req.auth.userId,

        deviceId,

        payload: body.keyUpload,

        model: deviceModel,
      });

      return res.status(result.created ? 201 : 200).json({
        device: result.device,

        one_time_key_counts: result.one_time_key_counts,
      });
    },
  );

  return router;
}
