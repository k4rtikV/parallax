import { randomBytes, createPublicKey, verify } from 'node:crypto';

import { ApiError } from '../errors/ApiError.js';

const CHALLENGE_TTL_MS = 120000;
const MAX_CHALLENGES = 1024;

const DOMAIN = 'parallax:crypto-maintenance:v1';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function invalidProof() {
  return new ApiError(403, 'CRYPTO_PROOF_INVALID', 'The cryptographic device proof is invalid.');
}

function expiredProof() {
  return new ApiError(
    409,
    'CRYPTO_CHALLENGE_INVALID',
    'The device challenge has expired or has already been used.',
  );
}

function decodeBase64(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+$/.test(value)) {
    throw invalidProof();
  }

  const bytes = Buffer.from(value, 'base64');

  if (bytes.length !== length || bytes.toString('base64').replace(/=+$/, '') !== value) {
    throw invalidProof();
  }

  return bytes;
}

function scopeMatches(first, second) {
  return (
    first.accountId === second.accountId &&
    first.deviceId === second.deviceId &&
    first.sessionId === second.sessionId
  );
}

/*
 * Domain-separated signing message.
 *
 * The raw upload string is signed exactly
 * as transmitted. No ambiguous JSON
 * reserialization of its contents.
 */

export function buildMaintenanceMessage({
  accountId,
  deviceId,
  sessionId,
  nonce,
  fallbackId,
  upload,
}) {
  return JSON.stringify([DOMAIN, accountId, deviceId, sessionId, nonce, fallbackId, upload]);
}

export function verifyMaintenanceSignature({ signingKey, signature, message }) {
  const publicKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, decodeBase64(signingKey, 32)]),

    format: 'der',
    type: 'spki',
  });

  const valid = verify(
    null,

    Buffer.from(message, 'utf8'),

    publicKey,

    decodeBase64(signature, 64),
  );

  if (!valid) {
    throw invalidProof();
  }
}

/* ========================================
   BOUNDED SINGLE-USE CHALLENGE STORE
   ======================================== */

export function createDeviceProofStore({
  now = Date.now,
  limit = MAX_CHALLENGES,
  buildMessage = buildMaintenanceMessage,
} = {}) {
  const challenges = new Map();

  function pruneExpired() {
    const currentTime = now();

    for (const [nonce, challenge] of challenges) {
      if (challenge.expiresAt <= currentTime) {
        challenges.delete(nonce);
      }
    }
  }

  function issue(scope, fallbackId) {
    pruneExpired();

    if (challenges.size >= limit) {
      throw new ApiError(503, 'CRYPTO_CHALLENGE_BUSY', 'The device challenge service is busy.');
    }

    const nonce = randomBytes(32).toString('base64url');

    challenges.set(nonce, {
      scope: {
        accountId: scope.accountId,
        deviceId: scope.deviceId,
        sessionId: scope.sessionId,
      },

      fallbackId,

      expiresAt: now() + CHALLENGE_TTL_MS,
    });

    return nonce;
  }

  function consume({ scope, nonce, upload, signature, signingKey }) {
    pruneExpired();

    const challenge = challenges.get(nonce);

    if (!challenge) {
      throw expiredProof();
    }

    if (!scopeMatches(challenge.scope, scope)) {
      throw invalidProof();
    }

    if (typeof upload !== 'string' || Buffer.byteLength(upload, 'utf8') > 128 * 1024) {
      throw invalidProof();
    }

    const message = buildMessage({
      ...scope,

      nonce,

      fallbackId: challenge.fallbackId,

      upload,
    });

    verifyMaintenanceSignature({
      signingKey,
      signature,
      message,
    });

    /*
     * No asynchronous boundary between
     * successful verification and removal.
     *
     * Concurrent requests cannot consume
     * the same challenge twice in this process.
     */

    challenges.delete(nonce);

    return {
      expectedFallbackId: challenge.fallbackId,
    };
  }

  return {
    issue,
    consume,
  };
}
