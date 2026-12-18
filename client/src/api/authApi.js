import { usernameSchema, normalizeUsername } from '@parallax/shared';

const BASE_URL = '/api/auth';

const REQUEST_TIMEOUT_MS = 15000;

const SESSION_ID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

export class AuthApiError extends Error {
  constructor(status, code, message) {
    super(message);

    this.name = 'AuthApiError';
    this.status = status;
    this.code = code;
  }
}

const ERROR_MESSAGES = {
  INVALID_CREDENTIALS: 'Incorrect username or password.',

  INVALID_PASSWORD: 'The password format is invalid.',

  USERNAME_UNAVAILABLE: 'This username is unavailable.',

  RATE_LIMITED: 'Too many requests. Please try again later.',

  DISCOVERY_RATE_LIMITED: 'Lookup limit reached. Please try again later.',

  INVALID_DISCOVERY_REQUEST: 'Enter a valid exact username.',

  SESSION_CHANGED: 'Your authenticated session has changed. Please try again.',

  LOGIN_RATE_LIMITED: 'Too many login attempts. Please try again later.',

  SESSION_LIMIT_REACHED: 'You have reached the five-session limit.',

  ACCOUNT_SWITCH_REQUIRES_LOGOUT: 'Log out of your current account before signing into another.',

  HASHING_BUSY: 'Authentication is busy. Please try again shortly.',

  DATABASE_UNAVAILABLE: 'The account service is temporarily unavailable.',

  AUTHENTICATION_REQUIRED: 'Please sign in to continue.',

  ORIGIN_NOT_ALLOWED: 'This application origin is not permitted.',

  SESSION_NOT_FOUND: 'This session no longer exists. Refresh the session list.',

  INVALID_SESSION_ID: 'The session identifier is invalid.',
};

/* ========================================
   HTTP REQUEST
   ======================================== */

async function request(path, { method = 'GET', body, signal } = {}) {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);

  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;

  let response;

  try {
    response = await fetch(`${BASE_URL}${path}`, {
      method,

      credentials: 'same-origin',

      cache: 'no-store',

      redirect: 'error',

      signal: requestSignal,

      headers:
        body === undefined
          ? {
              Accept: 'application/json',
            }
          : {
              Accept: 'application/json',

              'Content-Type': 'application/json',
            },

      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (signal?.aborted) {
      throw error;
    }

    throw new AuthApiError(
      0,
      'NETWORK_ERROR',
      'Unable to reach the account service. Check your connection and try again.',
    );
  }

  let data;

  try {
    data = await response.json();
  } catch {
    throw new AuthApiError(
      response.status,
      'INVALID_RESPONSE',
      'The account service returned an unexpected response.',
    );
  }

  if (!response.ok) {
    const code = data?.error?.code ?? 'REQUEST_FAILED';

    throw new AuthApiError(
      response.status,

      code,

      Object.hasOwn(ERROR_MESSAGES, code)
        ? ERROR_MESSAGES[code]
        : 'The request could not be completed. Please try again.',
    );
  }

  return data;
}

/* ========================================
   RESPONSE VALIDATION
   ======================================== */

function isValidDate(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

function validateIdentity(data) {
  const user = data?.user;
  const session = data?.session;

  const valid =
    typeof user?.id === 'string' &&
    /^[a-f0-9]{24}$/i.test(user.id) &&
    typeof user.username === 'string' &&
    /^_[a-z0-9.]{3,24}$/.test(user.username) &&
    isValidDate(user.createdAt) &&
    typeof session?.id === 'string' &&
    session.id.length > 0 &&
    isValidDate(session.expiresAt) &&
    isValidDate(session.absoluteExpiresAt);

  if (!valid) {
    throw new AuthApiError(
      502,
      'INVALID_IDENTITY',
      'The server returned an invalid account identity.',
    );
  }

  return {
    user: {
      id: user.id,

      username: user.username,

      createdAt: user.createdAt,
    },

    session: {
      id: session.id,

      expiresAt: session.expiresAt,

      absoluteExpiresAt: session.absoluteExpiresAt,
    },
  };
}

function invalidSessionResponse() {
  return new AuthApiError(
    502,
    'INVALID_SESSION_RESPONSE',
    'The server returned invalid session information.',
  );
}

function sessionChanged() {
  return new AuthApiError(
    409,
    'SESSION_CHANGED',
    'Your authenticated session has changed. Please try again.',
  );
}

/* ========================================
   SESSION RESTORATION
   ======================================== */

export async function getIdentity(signal) {
  try {
    return validateIdentity(await request('/me', { signal }));
  } catch (error) {
    if (error.status === 401 && error.code === 'AUTHENTICATION_REQUIRED') {
      return null;
    }

    throw error;
  }
}

/* ========================================
   LOGIN
   ======================================== */

export async function loginAccount(credentials) {
  const result = await request('/login', {
    method: 'POST',

    body: credentials,
  });

  const identity = await getIdentity();

  if (!identity || identity.user.id !== result?.user?.id) {
    throw new AuthApiError(
      401,
      'SESSION_NOT_CONFIRMED',
      'Login could not be confirmed. Refresh the application or try signing in again.',
    );
  }

  return identity;
}

/* ========================================
   REGISTRATION
   ======================================== */

export async function signupAccount(credentials) {
  await request('/register', {
    method: 'POST',

    body: credentials,
  });

  try {
    return await loginAccount(credentials);
  } catch {
    throw new AuthApiError(
      409,
      'ACCOUNT_CREATED_LOGIN_FAILED',
      'Your account was created, but automatic login failed. Switch to Login or refresh to check your session.',
    );
  }
}

/* ========================================
   CURRENT SESSION LOGOUT
   ======================================== */

export async function logoutAccount() {
  await request('/logout', {
    method: 'POST',
  });
}

/* ========================================
   STALE IDENTITY PROTECTION
   ======================================== */

export async function ensureCurrentIdentity(expected) {
  const current = await getIdentity();

  if (
    !current ||
    current.user.id !== expected.user.id ||
    current.session.id !== expected.session.id
  ) {
    throw sessionChanged();
  }

  return current;
}

/* ========================================
   ACTIVE SESSION LIST
   ======================================== */

export async function listSessions(expectedSessionId, signal) {
  const data = await request('/sessions', {
    signal,
  });

  if (!Array.isArray(data?.sessions) || data.sessions.length > 5) {
    throw invalidSessionResponse();
  }

  const sessions = data.sessions.map((session) => {
    if (
      typeof session?.id !== 'string' ||
      !SESSION_ID_PATTERN.test(session.id) ||
      typeof session.current !== 'boolean' ||
      !isValidDate(session.createdAt) ||
      !isValidDate(session.lastActivityAt) ||
      !isValidDate(session.expiresAt) ||
      !isValidDate(session.absoluteExpiresAt)
    ) {
      throw invalidSessionResponse();
    }

    return {
      id: session.id,

      current: session.current,

      createdAt: session.createdAt,

      lastActivityAt: session.lastActivityAt,

      expiresAt: session.expiresAt,

      absoluteExpiresAt: session.absoluteExpiresAt,
    };
  });

  if (new Set(sessions.map((session) => session.id)).size !== sessions.length) {
    throw invalidSessionResponse();
  }

  const currentSessions = sessions.filter((session) => session.current);

  if (currentSessions.length !== 1 || currentSessions[0].id !== expectedSessionId) {
    throw sessionChanged();
  }

  return sessions.sort(
    (first, second) =>
      Number(second.current) - Number(first.current) ||
      Date.parse(second.lastActivityAt) - Date.parse(first.lastActivityAt),
  );
}

/* ========================================
   INDIVIDUAL SESSION REVOCATION
   ======================================== */

export async function revokeSession(sessionId) {
  if (typeof sessionId !== 'string' || !SESSION_ID_PATTERN.test(sessionId)) {
    throw new AuthApiError(400, 'INVALID_SESSION_ID', 'The session identifier is invalid.');
  }

  const data = await request(`/sessions/${sessionId}`, {
    method: 'DELETE',
  });

  if (typeof data?.currentSessionRevoked !== 'boolean') {
    throw invalidSessionResponse();
  }

  return {
    currentSessionRevoked: data.currentSessionRevoked,
  };
}

/* ========================================
   LOGOUT ALL SESSIONS
   ======================================== */

export async function logoutAllSessions() {
  const data = await request('/logout-all', {
    method: 'POST',
  });

  if (!Number.isSafeInteger(data?.revokedCount) || data.revokedCount < 0) {
    throw invalidSessionResponse();
  }

  return {
    revokedCount: data.revokedCount,
  };
}

/* ========================================
   AUTHENTICATED USER DISCOVERY
   ======================================== */

export async function findUserByUsername(username, sessionId, signal) {
  if (
    !usernameSchema.safeParse(username).success ||
    typeof sessionId !== 'string' ||
    !SESSION_ID_PATTERN.test(sessionId)
  ) {
    throw new AuthApiError(400, 'INVALID_DISCOVERY_REQUEST', 'Enter a valid exact username.');
  }

  const canonical = normalizeUsername(username);
  const data = await request('/discover', {
    method: 'POST',
    body: { username: canonical, sessionId },
    signal,
  });

  if (data?.sessionId !== sessionId) throw sessionChanged();
  if (data.user === null) return null;

  const user = data.user;
  if (
    typeof user?.id !== 'string' ||
    !/^[a-f0-9]{24}$/i.test(user.id) ||
    user.username !== canonical
  ) {
    throw new AuthApiError(
      502,
      'INVALID_DISCOVERY_RESPONSE',
      'The account service returned an invalid lookup result.',
    );
  }

  return { id: user.id, username: user.username };
}
