import { rateLimit } from 'express-rate-limit';

import { ApiError, sendApiError } from '../errors/ApiError.js';

export const DEVELOPMENT_ORIGIN = 'http://localhost:5173';

export const REGISTRATION_LIMIT = Object.freeze({
  windowMs: 15 * 60 * 1000,

  maxRequests: 12,
});

const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

/* ========================================
   DEVELOPMENT REQUEST BOUNDARY
   ======================================== */

export function requireDevelopmentOrigin(req, _res, next) {
  const origin = req.get('Origin');

  const remoteAddress = req.socket.remoteAddress;

  if (origin !== DEVELOPMENT_ORIGIN || !LOOPBACK_ADDRESSES.has(remoteAddress)) {
    return next(
      new ApiError(
        403,

        'ORIGIN_NOT_ALLOWED',

        'The request origin is not permitted.',
      ),
    );
  }

  return next();
}

/* ========================================
   JSON CONTENT TYPE
   ======================================== */

export function requireJson(req, _res, next) {
  if (!req.is('application/json')) {
    return next(
      new ApiError(
        415,

        'JSON_REQUIRED',

        'Content-Type must be application/json.',
      ),
    );
  }

  return next();
}

/* ========================================
   REGISTRATION RATE LIMITING
   ======================================== */

export function createRegistrationLimiter() {
  return rateLimit({
    windowMs: REGISTRATION_LIMIT.windowMs,

    limit: REGISTRATION_LIMIT.maxRequests,

    standardHeaders: 'draft-8',

    legacyHeaders: false,

    passOnStoreError: false,

    handler(_req, res) {
      return sendApiError(
        res,

        429,

        'RATE_LIMITED',

        'Too many registration requests. Please try again later.',
      );
    },
  });
}
