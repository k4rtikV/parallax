import express from 'express';

import { registerAccount, authenticateAccount } from '../services/authService.js';

import { issueSession, findActiveSession } from '../services/sessionService.js';

import {
  listActiveSessions,
  revokeSessionByToken,
  revokeOwnedSession,
  revokeAllSessions,
} from '../services/sessionLifecycleService.js';

import {
  consumeNetworkLoginAttempt,
  consumeDiscoveryAttempt,
} from '../services/throttleService.js';
import { parseDiscoveryRequest, discoverUser } from '../services/userDiscoveryService.js';

import { getSessionModel } from '../models/Session.js';

import { getAuthThrottleModel } from '../models/AuthThrottle.js';

import {
  readSessionToken,
  setSessionCookie,
  clearSessionCookie,
} from '../security/sessionToken.js';

import {
  createRegistrationLimiter,
  requireDevelopmentOrigin,
  requireJson,
} from '../middleware/authSecurity.js';

import { createRequireAuth, requireDevelopmentRead } from '../middleware/requireAuth.js';

import { ApiError } from '../errors/ApiError.js';

const SESSION_ID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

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

  const requireAuth = createRequireAuth({
    userModel,

    sessionModel,

    databaseConnected,
  });

  const requireAuthWithoutRenewal = createRequireAuth({
    userModel,

    sessionModel,

    databaseConnected,

    renewActivity: false,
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

      /*
       * Prevent cross-account cookie replacement
       * from leaving an existing session orphaned.
       */

      if (previousToken) {
        const previousSession = await findActiveSession(
          previousToken,

          sessionModel,
        );

        if (previousSession && String(previousSession.userId) !== user.id) {
          throw new ApiError(
            409,

            'ACCOUNT_SWITCH_REQUIRES_LOGOUT',

            'Log out of the current account before signing into another account.',
          );
        }
      }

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
     CURRENT AUTHENTICATED ACCOUNT
     ====================================== */

  router.get(
    '/me',

    requireDevelopmentRead,

    requireAuth,

    (req, res) => {
      return res.status(200).json({
        user: req.auth.user,

        session: {
          id: req.auth.sessionId,

          expiresAt: req.auth.expiresAt,

          absoluteExpiresAt: req.auth.absoluteExpiresAt,
        },
      });
    },
  );

  /* ======================================
     EXACT USERNAME DISCOVERY
     ====================================== */

  router.post(
    '/discover',
    requireDevelopmentOrigin,
    requireAuthWithoutRenewal,
    requireJson,
    parseCredentials,
    async (req, res) => {
      await consumeDiscoveryAttempt(req.auth.userId, throttleModel);
      const username = parseDiscoveryRequest(req.body, req.auth);
      const user = await discoverUser(username, req.auth, userModel);
      return res.status(200).json({ user, sessionId: req.auth.sessionId });
    },
  );

  /* ======================================
     ACTIVE SESSION LIST
     ====================================== */

  router.get(
    '/sessions',

    requireDevelopmentRead,

    requireAuth,

    async (req, res) => {
      const sessions = await listActiveSessions(
        req.auth.userId,

        req.auth.sessionId,

        sessionModel,
      );

      return res.status(200).json({
        sessions,
      });
    },
  );

  /* ======================================
     CURRENT SESSION LOGOUT
     ====================================== */

  router.post(
    '/logout',

    requireDevelopmentOrigin,

    async (req, res) => {
      const token = readSessionToken(req);

      if (token) {
        requireDatabase();

        await revokeSessionByToken(
          token,

          sessionModel,
        );
      }

      /*
       * Clear the browser cookie only after
       * the revocation operation succeeds.
       *
       * Missing and expired sessions are
       * harmless: logout remains idempotent.
       */

      clearSessionCookie(res);

      return res.status(200).json({
        message: 'Logged out successfully.',
      });
    },
  );

  /* ======================================
     LOGOUT FROM ALL SESSIONS
     ====================================== */

  router.post(
    '/logout-all',

    requireDevelopmentOrigin,

    requireAuthWithoutRenewal,

    async (req, res) => {
      const revokedCount = await revokeAllSessions(
        req.auth.userId,

        sessionModel,
      );

      clearSessionCookie(res);

      return res.status(200).json({
        message: 'All sessions revoked.',

        revokedCount,
      });
    },
  );

  /* ======================================
     REVOKE A SPECIFIC SESSION
     ====================================== */

  router.delete(
    '/sessions/:id',

    requireDevelopmentOrigin,

    requireAuthWithoutRenewal,

    async (req, res) => {
      const sessionId = req.params.id;

      if (!SESSION_ID_PATTERN.test(sessionId)) {
        throw new ApiError(
          400,

          'INVALID_SESSION_ID',

          'The session identifier is invalid.',
        );
      }

      const revoked = await revokeOwnedSession(
        req.auth.userId,

        sessionId,

        sessionModel,
      );

      if (!revoked) {
        throw new ApiError(
          404,

          'SESSION_NOT_FOUND',

          'The requested session was not found.',
        );
      }

      const currentSessionRevoked = sessionId === req.auth.sessionId;

      if (currentSessionRevoked) {
        clearSessionCookie(res);
      }

      return res.status(200).json({
        message: 'Session revoked.',

        currentSessionRevoked,
      });
    },
  );

  /* ======================================
     RATE LIMIT RESPONSE HEADERS
     ====================================== */

  router.use((error, _req, res, next) => {
    if (
      error instanceof ApiError &&
      ['LOGIN_RATE_LIMITED', 'DISCOVERY_RATE_LIMITED'].includes(error.code)
    ) {
      res.set(
        'Retry-After',

        String(error.retryAfter),
      );
    }

    return next(error);
  });

  return router;
}
