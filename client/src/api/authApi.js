const BASE_URL = '/api/auth';

const REQUEST_TIMEOUT_MS = 15000;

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
  LOGIN_RATE_LIMITED: 'Too many login attempts. Please try again later.',
  SESSION_LIMIT_REACHED: 'You have reached the five-session limit.',
  ACCOUNT_SWITCH_REQUIRES_LOGOUT: 'Log out of your current account before signing into another.',
  HASHING_BUSY: 'Authentication is busy. Please try again shortly.',
  DATABASE_UNAVAILABLE: 'The account service is temporarily unavailable.',
  AUTHENTICATION_REQUIRED: 'Please sign in to continue.',
  ORIGIN_NOT_ALLOWED: 'This application origin is not permitted.',
};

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
          ? { Accept: 'application/json' }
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

function validateIdentity(data) {
  const user = data?.user;
  const session = data?.session;

  const valid =
    typeof user?.id === 'string' &&
    /^[a-f0-9]{24}$/i.test(user.id) &&
    typeof user.username === 'string' &&
    /^_[a-z0-9.]{3,24}$/.test(user.username) &&
    Number.isFinite(Date.parse(user.createdAt)) &&
    typeof session?.id === 'string' &&
    session.id.length > 0 &&
    Number.isFinite(Date.parse(session.expiresAt)) &&
    Number.isFinite(Date.parse(session.absoluteExpiresAt));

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

/* Restore a server-confirmed session. */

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

/* Authenticate, then confirm that the cookie works. */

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

/* Preserve our existing registration API contract. */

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

export async function logoutAccount() {
  await request('/logout', {
    method: 'POST',
  });
}
