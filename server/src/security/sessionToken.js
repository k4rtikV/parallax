import { createHash, randomBytes } from 'node:crypto';

import { SESSION_POLICY } from '../models/Session.js';

export const SESSION_COOKIE_NAME = 'parallax_session';

const TOKEN_BYTES = 32;

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function createSessionToken() {
  return randomBytes(TOKEN_BYTES).toString('base64url');
}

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

/* Read only our specific cookie.
 * Reject ambiguous duplicate cookie names.
 */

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

/* Development-only cookie configuration.
 * Production will require HTTPS and Secure.
 */

export function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: false,
    sameSite: 'strict',
    path: '/',
    maxAge: SESSION_POLICY.absoluteLifetimeMs,
  });
}
