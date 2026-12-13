import Session, { SESSION_POLICY } from '../models/Session.js';

import { hashSessionToken } from '../security/sessionToken.js';

export const ACTIVITY_UPDATE_INTERVAL_MS = 5 * 60 * 1000;

/* ========================================
   ACTIVE SESSION FILTER
   ======================================== */

function activeSessionFilter(now = new Date()) {
  return {
    expiresAt: { $gt: now },

    absoluteExpiresAt: { $gt: now },
  };
}

/* ========================================
   SAFE SESSION REPRESENTATION
   ======================================== */

export function toPublicSession(session, currentSessionId) {
  return {
    id: session.sessionId,

    current: session.sessionId === currentSessionId,

    createdAt: session.createdAt,

    lastActivityAt: session.lastActivityAt,

    expiresAt: session.expiresAt,

    absoluteExpiresAt: session.absoluteExpiresAt,
  };
}

/* ========================================
   INACTIVITY RENEWAL
   ======================================== */

export async function renewSessionActivity(
  session,

  token,

  sessionModel = Session,
) {
  const tokenHash = hashSessionToken(token);

  if (!tokenHash) return null;

  const now = new Date();

  const nowMs = now.getTime();

  const absoluteExpiry = session.absoluteExpiresAt.getTime();

  if (session.expiresAt.getTime() <= nowMs || absoluteExpiry <= nowMs) {
    return null;
  }

  const elapsed = nowMs - session.lastActivityAt.getTime();

  /*
   * Avoid a database write for every
   * authenticated request.
   */

  if (elapsed < ACTIVITY_UPDATE_INTERVAL_MS) {
    return session;
  }

  const nextExpiry = new Date(
    Math.min(
      nowMs + SESSION_POLICY.idleLifetimeMs,

      absoluteExpiry,
    ),
  );

  /*
   * Match the same session generation
   * and token.
   *
   * A revoked, rotated or expired session
   * must not be recreated by renewal.
   */

  return sessionModel.findOneAndUpdate(
    {
      _id: session._id,

      sessionId: session.sessionId,

      userId: session.userId,

      tokenHash,

      expiresAt: { $gt: now },

      absoluteExpiresAt: {
        $eq: session.absoluteExpiresAt,
        $gt: now,
      },
    },

    {
      $max: {
        lastActivityAt: now,

        expiresAt: nextExpiry,
      },
    },

    {
      returnDocument: 'after',

      upsert: false,
    },
  );
}

/* ========================================
   LIST ACTIVE ACCOUNT SESSIONS
   ======================================== */

export async function listActiveSessions(
  userId,

  currentSessionId,

  sessionModel = Session,
) {
  const sessions = await sessionModel
    .find({
      userId,

      ...activeSessionFilter(),
    })
    .sort({
      lastActivityAt: -1,
    })
    .limit(SESSION_POLICY.maxSessions);

  return sessions.map((session) =>
    toPublicSession(
      session,

      currentSessionId,
    ),
  );
}

/* ========================================
   REVOKE SESSION BY TOKEN
   ======================================== */

export async function revokeSessionByToken(
  token,

  sessionModel = Session,
) {
  const tokenHash = hashSessionToken(token);

  if (!tokenHash) return false;

  const result = await sessionModel.deleteOne({
    tokenHash,
  });

  return result.deletedCount === 1;
}

/* ========================================
   REVOKE AN OWNED SESSION
   ======================================== */

export async function revokeOwnedSession(
  userId,

  sessionId,

  sessionModel = Session,
) {
  const result = await sessionModel.deleteOne({
    userId,

    sessionId,
  });

  return result.deletedCount === 1;
}

/* ========================================
   REVOKE ALL ACCOUNT SESSIONS
   ======================================== */

export async function revokeAllSessions(
  userId,

  sessionModel = Session,
) {
  const result = await sessionModel.deleteMany({
    userId,
  });

  return result.deletedCount;
}
