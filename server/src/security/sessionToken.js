import { createHash, randomBytes } from 'node:crypto';

import { SESSION_POLICY } from '../models/Session.js';

export const SESSION_COOKIE_NAME = 'parallax_session';

const TOKEN_BYTES = 32;

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/*
 * Local development only.
 * Production must use HTTPS and Secure cookies.
 */

const COOKIE_OPTIONS = Object.freeze({
  httpOnly: true,
  secure: false,
  sameSite: 'strict',
  path: '/',
});

/* ========================================
   TOKEN GENERATION
   ======================================== */

export function createSessionToken() {
  return randomBytes(TOKEN_BYTES).toString('base64url');
}

/* ========================================
   TOKEN VALIDATION AND HASHING
   ======================================== */

export function hashSessionToken(token) {
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
    return null;
  }

  const decoded = Buffer.from(token, 'base64url');

  if (decoded.length !== TOKEN_BYTES || decoded.toString('base64url') !== token) {
    return null;
  }

  return createHash('sha256').update(token, 'ascii').digest('hex');
}

/* ========================================
   COOKIE EXTRACTION
   ======================================== */

export function readSessionToken(req) {
  const header = req.headers.cookie;

  if (typeof header !== 'string') {
    return null;
  }

  const matches = [];

  for (const part of header.split(';')) {
    const separator = part.indexOf('=');

    if (separator < 0) continue;

    const name = part.slice(0, separator).trim();

    if (name === SESSION_COOKIE_NAME) {
      matches.push(part.slice(separator + 1).trim());
    }
  }

  if (matches.length !== 1) {
    return null;
  }

  const token = matches[0];

  return hashSessionToken(token) ? token : null;
}

/* ========================================
   ISSUE AUTHENTICATION COOKIE
   ======================================== */

export function setSessionCookie(res, token) {
  res.cookie(
    SESSION_COOKIE_NAME,

    token,

    {
      ...COOKIE_OPTIONS,

      maxAge: SESSION_POLICY.absoluteLifetimeMs,
    },
  );
}

/* ========================================
   CLEAR AUTHENTICATION COOKIE
   ======================================== */

export function clearSessionCookie(res) {
  res.clearCookie(
    SESSION_COOKIE_NAME,

    COOKIE_OPTIONS,
  );
}
