import { USER_STATUS, toPublicUser } from '../models/User.js';

import { findActiveSession } from '../services/sessionService.js';

import { renewSessionActivity } from '../services/sessionLifecycleService.js';

import { readSessionToken } from '../security/sessionToken.js';

import { DEVELOPMENT_ORIGIN } from './authSecurity.js';

import { ApiError } from '../errors/ApiError.js';

const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

function authenticationRequired() {
  return new ApiError(
    401,

    'AUTHENTICATION_REQUIRED',

    'Please sign in to continue.',
  );
}

/* ========================================
   READ REQUEST SECURITY BOUNDARY
   ======================================== */

/*
 * Browsers do not always attach an Origin
 * header to same-origin GET requests.
 *
 * Reject explicitly foreign origins and
 * cross-origin browser request metadata.
 */

export function requireDevelopmentRead(req, _res, next) {
  const origin = req.get('Origin');

  const fetchSite = req.get('Sec-Fetch-Site');

  if (
    !LOOPBACK_ADDRESSES.has(req.socket.remoteAddress) ||
    (origin !== undefined && origin !== DEVELOPMENT_ORIGIN) ||
    (fetchSite !== undefined && fetchSite !== 'same-origin' && fetchSite !== 'none')
  ) {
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
   AUTHENTICATION MIDDLEWARE FACTORY
   ======================================== */

export function createRequireAuth({
  userModel,

  sessionModel,

  databaseConnected,

  renewActivity = true,
}) {
  return async function requireAuth(req, _res, next) {
    if (!databaseConnected()) {
      throw new ApiError(
        503,

        'DATABASE_UNAVAILABLE',

        'The account service is temporarily unavailable.',
      );
    }

    const token = readSessionToken(req);

    if (!token) {
      throw authenticationRequired();
    }

    let session = await findActiveSession(
      token,

      sessionModel,
    );

    if (!session) {
      throw authenticationRequired();
    }

    const user = await userModel.findOne({
      _id: session.userId,

      status: USER_STATUS.ACTIVE,
    });

    /*
     * A valid token is insufficient if
     * the associated account no longer
     * exists or is disabled.
     */

    if (!user) {
      throw authenticationRequired();
    }

    if (renewActivity) {
      session = await renewSessionActivity(
        session,

        token,

        sessionModel,
      );

      if (!session) {
        throw authenticationRequired();
      }
    }

    const now = Date.now();

    if (session.expiresAt.getTime() <= now || session.absoluteExpiresAt.getTime() <= now) {
      throw authenticationRequired();
    }

    /*
     * All identity fields originate from
     * the server-verified database records.
     *
     * Never authorize using a user ID
     * supplied in a request body.
     */

    req.auth = Object.freeze({
      userId: String(user._id),

      user: toPublicUser(user),

      sessionId: session.sessionId,

      expiresAt: session.expiresAt,

      absoluteExpiresAt: session.absoluteExpiresAt,
    });

    return next();
  };
}
