import { randomUUID } from 'node:crypto';

import Session, { SESSION_POLICY } from '../models/Session.js';

import { createSessionToken, hashSessionToken } from '../security/sessionToken.js';

import { ApiError } from '../errors/ApiError.js';

function createSessionRecord(now, tokenHash) {
  return {
    sessionId: randomUUID(),

    tokenHash,

    createdAt: now,

    lastActivityAt: now,

    expiresAt: new Date(now.getTime() + SESSION_POLICY.idleLifetimeMs),

    absoluteExpiresAt: new Date(now.getTime() + SESSION_POLICY.absoluteLifetimeMs),
  };
}

/* ========================================
   ISSUE A NEW SESSION
   ======================================== */

export async function issueSession(userId, previousToken = null, sessionModel = Session) {
  const now = new Date();

  const token = createSessionToken();

  const tokenHash = hashSessionToken(token);

  const record = createSessionRecord(now, tokenHash);

  const previousHash = hashSessionToken(previousToken);

  /*
   * If this browser already has a valid
   * session belonging to the same account,
   * rotate that session instead of consuming
   * another slot.
   */

  if (previousHash) {
    const rotated = await sessionModel.updateOne(
      {
        userId,

        tokenHash: previousHash,

        expiresAt: { $gt: now },

        absoluteExpiresAt: { $gt: now },
      },

      { $set: record },

      { runValidators: true },
    );

    if (rotated.matchedCount === 1) {
      return token;
    }
  }

  /*
   * Attempt to claim one of five slots.
   *
   * A unique compound index on userId and
   * slot prevents concurrent over-allocation.
   */

  for (let slot = 0; slot < SESSION_POLICY.maxSessions; slot += 1) {
    /*
     * Reclaim an expired slot atomically.
     */

    const reclaimed = await sessionModel.updateOne(
      {
        userId,
        slot,

        $or: [
          { expiresAt: { $lte: now } },

          {
            absoluteExpiresAt: {
              $lte: now,
            },
          },
        ],
      },

      { $set: record },

      { runValidators: true },
    );

    if (reclaimed.matchedCount === 1) {
      return token;
    }

    /*
     * Otherwise try to insert into an
     * unoccupied slot.
     */

    try {
      await sessionModel.create({
        userId,
        slot,
        ...record,
      });

      return token;
    } catch (error) {
      if (error.code !== 11000) {
        throw error;
      }

      /*
       * Another session already occupies
       * this slot. Attempt the next one.
       */
    }
  }

  throw new ApiError(
    409,
    'SESSION_LIMIT_REACHED',
    'The maximum number of active sessions has been reached.',
  );
}

/* ========================================
   FIND AN UNEXPIRED SESSION
   ======================================== */

export async function findActiveSession(token, sessionModel = Session) {
  const tokenHash = hashSessionToken(token);

  if (!tokenHash) {
    return null;
  }

  const now = new Date();

  return sessionModel.findOne({
    tokenHash,

    expiresAt: { $gt: now },

    absoluteExpiresAt: { $gt: now },
  });
}
