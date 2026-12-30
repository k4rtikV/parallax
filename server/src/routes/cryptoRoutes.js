import express from 'express';

import { rateLimit } from 'express-rate-limit';

import { getCryptoDeviceModel } from '../models/CryptoDevice.js';

import { getSessionModel } from '../models/Session.js';
import { getAuthThrottleModel } from '../models/AuthThrottle.js';
import { authenticateAccount } from '../services/authService.js';
import { consumeNetworkLoginAttempt } from '../services/throttleService.js';
import { findActiveSession } from '../services/sessionService.js';
import { readSessionToken } from '../security/sessionToken.js';

import { createRequireAuth, requireDevelopmentRead } from '../middleware/requireAuth.js';

import { requireDevelopmentOrigin, requireJson } from '../middleware/authSecurity.js';

import {
  registerCryptoDevice,
  listCryptoDevices,
  retireCryptoDevice,
} from '../services/cryptoDeviceService.js';

import { createCryptoMaintenanceRouter } from './cryptoMaintenanceRoutes.js';
import { createDeviceTrustRouter } from './deviceTrustRoutes.js';
import { createDeviceAuthorization, unauthorizedDevice } from '../services/deviceAuthorization.js';
import { assertLegacyRetirementAllowed } from '../services/deviceTrustService.js';

import { ApiError, sendApiError } from '../errors/ApiError.js';

const DEVICE_PATTERN = /^[A-F0-9]{32}$/;

export function createCryptoRouter({
  userModel,

  databaseConnected,
  enforcement = false,

  sessionModel = getSessionModel(userModel.db),

  deviceModel = getCryptoDeviceModel(userModel.db),
  throttleModel = getAuthThrottleModel(userModel.db),
}) {
  const router = express.Router();
  const authorization = createDeviceAuthorization({ userModel, deviceModel, enabled: enforcement });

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
     LIST REGISTERED DEVICES
     ====================================== */

  router.get(
    '/devices',

    requireDevelopmentRead,

    requireAuth,

    async (req, res) => {
      const devices = await listCryptoDevices(
        req.auth.userId,

        deviceModel,
      );

      return res.status(200).json({
        devices,
      });
    },
  );

  /* ======================================
     INITIAL SIGNED KEY PUBLICATION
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

  /*
   * Retiring a lost device requires fresh account-password verification.
   * The server keeps its record so its device ID and signing keys cannot be reused.
   */
  router.post(
    '/devices/:deviceId/retire',
    requireDevelopmentOrigin,
    requireAuth,
    registrationLimiter,
    requireJson,
    express.json({ limit: '4kb', strict: true, inflate: false }),
    async (req, res) => {
      const { deviceId } = req.params;
      const body = req.body;
      if (
        !DEVICE_PATTERN.test(deviceId) ||
        !body ||
        typeof body !== 'object' ||
        Array.isArray(body) ||
        Object.keys(body).length !== 3 ||
        !Object.hasOwn(body, 'sessionId') ||
        !Object.hasOwn(body, 'password') ||
        body.confirm !== 'RETIRE'
      ) {
        throw new ApiError(
          400,
          'INVALID_CRYPTO_RETIREMENT',
          'The device retirement request is invalid.',
        );
      }

      if (body.sessionId !== req.auth.sessionId) {
        throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
      }

      await consumeNetworkLoginAttempt(throttleModel);
      const user = await authenticateAccount(
        { username: req.auth.user.username, password: body.password },
        userModel,
        throttleModel,
      );
      if (user.id !== req.auth.userId) {
        throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated account has changed.');
      }

      const current = await findActiveSession(readSessionToken(req), sessionModel);
      if (
        !current ||
        current.sessionId !== req.auth.sessionId ||
        String(current.userId) !== req.auth.userId
      ) {
        throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
      }

      if (enforcement) throw unauthorizedDevice();
      await assertLegacyRetirementAllowed({ accountId: req.auth.userId, userModel });

      const retiredId = await retireCryptoDevice({
        userId: req.auth.userId,
        deviceId,
        model: deviceModel,
      });
      return res.json({ deviceId: retiredId, retired: true, sessionId: req.auth.sessionId });
    },
  );

  /* ======================================
     DEVICE-AUTHENTICATED MAINTENANCE
     ====================================== */

  router.use(createDeviceTrustRouter({ requireAuth, userModel, deviceModel, enforcement }));

  router.use(
    createCryptoMaintenanceRouter({
      requireAuth,
      deviceModel,
      authorization,
    }),
  );

  return router;
}
