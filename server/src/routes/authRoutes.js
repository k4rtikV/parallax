import express from 'express';

import { registerAccount, authenticateAccount } from '../services/authService.js';

import { issueSession } from '../services/sessionService.js';

import { consumeNetworkLoginAttempt } from '../services/throttleService.js';

import { getSessionModel } from '../models/Session.js';

import { getAuthThrottleModel } from '../models/AuthThrottle.js';

import { readSessionToken, setSessionCookie } from '../security/sessionToken.js';

import {
  createRegistrationLimiter,
  requireDevelopmentOrigin,
  requireJson,
} from '../middleware/authSecurity.js';

import { ApiError } from '../errors/ApiError.js';

export function createAuthRouter({
  userModel,

  databaseConnected,

  sessionModel = getSessionModel(userModel.db),

  throttleModel = getAuthThrottleModel(userModel.db),
}) {
  const router = express.Router();

  const registrationLimiter = createRegistrationLimiter();

  const parseCredentials = express.json({
    limit: '8kb',
    strict: true,
    inflate: false,
  });

  function requireDatabase() {
    if (!databaseConnected()) {
      throw new ApiError(
        503,

        'DATABASE_UNAVAILABLE',

        'The account service is temporarily unavailable.',
      );
    }
  }

  /* ======================================
     REGISTRATION
     ====================================== */

  router.post(
    '/register',

    requireDevelopmentOrigin,

    registrationLimiter,

    requireJson,

    parseCredentials,

    async (req, res) => {
      requireDatabase();

      const user = await registerAccount(
        req.body,

        userModel,
      );

      return res.status(201).json({
        message: 'Account created successfully.',

        user,
      });
    },
  );

  /* ======================================
     LOGIN
     ====================================== */

  router.post(
    '/login',

    requireDevelopmentOrigin,

    async (_req, _res, next) => {
      requireDatabase();

      await consumeNetworkLoginAttempt(throttleModel);

      return next();
    },

    requireJson,

    parseCredentials,

    async (req, res) => {
      requireDatabase();

      const user = await authenticateAccount(
        req.body,

        userModel,

        throttleModel,
      );

      const previousToken = readSessionToken(req);

      const token = await issueSession(
        user.id,

        previousToken,

        sessionModel,
      );

      setSessionCookie(res, token);

      return res.status(200).json({
        message: 'Login successful.',

        user,
      });
    },
  );

  /* ======================================
     RATE LIMIT RESPONSE HEADERS
     ====================================== */

  router.use((error, _req, res, next) => {
    if (error instanceof ApiError && error.code === 'LOGIN_RATE_LIMITED') {
      res.set(
        'Retry-After',

        String(error.retryAfter),
      );
    }

    return next(error);
  });

  return router;
}
