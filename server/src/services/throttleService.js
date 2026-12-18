import { createHash } from 'node:crypto';

import AuthThrottle from '../models/AuthThrottle.js';

import { ApiError } from '../errors/ApiError.js';

export const LOGIN_LIMITS = Object.freeze({
  windowMs: 15 * 60 * 1000,

  networkAttempts: 60,

  accountAttempts: 8,
});

export const DISCOVERY_LIMITS = Object.freeze({ accountAttempts: 30, networkAttempts: 180 });

function createRateLimitError(expiresAt, code) {
  const error = new ApiError(
    429,

    code,

    code === 'DISCOVERY_RATE_LIMITED'
      ? 'Too many discovery requests. Please try again later.'
      : 'Too many login attempts. Please try again later.',
  );

  error.retryAfter = Math.max(
    1,

    Math.ceil((expiresAt.getTime() - Date.now()) / 1000),
  );

  return error;
}

/* ========================================
   ATOMIC FIXED-WINDOW COUNTER
   ======================================== */

async function consumeAttempt(
  scope,

  identity,

  limit,

  throttleModel,

  code = 'LOGIN_RATE_LIMITED',
) {
  const now = Date.now();

  const bucket = Math.floor(now / LOGIN_LIMITS.windowMs);

  const expiresAt = new Date((bucket + 1) * LOGIN_LIMITS.windowMs);

  const key = createHash('sha256')
    .update(JSON.stringify([scope, identity, bucket]))
    .digest('hex');

  const filter = {
    _id: key,

    count: { $lt: limit },
  };

  const update = {
    $inc: {
      count: 1,
    },

    $setOnInsert: {
      expiresAt,
    },
  };

  let result;

  try {
    result = await throttleModel.updateOne(
      filter,

      update,

      {
        upsert: true,
        setDefaultsOnInsert: false,
      },
    );
  } catch (error) {
    if (error.code !== 11000) {
      throw error;
    }

    /*
     * Either another request inserted this
     * counter concurrently, or the existing
     * counter is already at its limit.
     *
     * Retry without allowing another insert.
     */

    result = await throttleModel.updateOne(
      filter,

      update,

      { upsert: false },
    );
  }

  if (!result.acknowledged || (result.matchedCount !== 1 && result.upsertedCount !== 1)) {
    throw createRateLimitError(expiresAt, code);
  }
}

/* ========================================
   DEVELOPMENT NETWORK BUDGET
   ======================================== */

export async function consumeNetworkLoginAttempt(throttleModel = AuthThrottle) {
  /*
   * The Vite development proxy uses
   * loopback connections.
   *
   * Do not trust arbitrary forwarded
   * client IP headers.
   */

  return consumeAttempt(
    'network',

    'development-loopback',

    LOGIN_LIMITS.networkAttempts,

    throttleModel,
  );
}

/* ========================================
   PER-USERNAME BUDGET
   ======================================== */

export async function consumeAccountLoginAttempt(
  canonicalUsername,

  throttleModel = AuthThrottle,
) {
  return consumeAttempt(
    'account',

    canonicalUsername,

    LOGIN_LIMITS.accountAttempts,

    throttleModel,
  );
}

export async function consumeDiscoveryAttempt(userId, throttleModel = AuthThrottle) {
  await consumeAttempt(
    'discovery-account',
    userId,
    DISCOVERY_LIMITS.accountAttempts,
    throttleModel,
    'DISCOVERY_RATE_LIMITED',
  );
  await consumeAttempt(
    'discovery-network',
    'development-loopback',
    DISCOVERY_LIMITS.networkAttempts,
    throttleModel,
    'DISCOVERY_RATE_LIMITED',
  );
}
