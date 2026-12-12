import { signupSchema } from '@parallax/shared';

import User, { toPublicUser } from '../models/User.js';

import { canonicalizeUsername, isReservedUsername } from '../security/usernamePolicy.js';

import { hashPassword } from '../security/passwordService.js';

import { ApiError } from '../errors/ApiError.js';

function usernameUnavailable() {
  return new ApiError(
    409,

    'USERNAME_UNAVAILABLE',

    'This username is unavailable.',
  );
}

/* ========================================
   CREATE ACCOUNT
   ======================================== */

export async function registerAccount(
  payload,

  userModel = User,
) {
  const validation = signupSchema.safeParse(payload);

  if (!validation.success) {
    throw new ApiError(
      400,

      'INVALID_CREDENTIALS',

      'The supplied username or password is invalid.',
    );
  }

  const { password } = validation.data;

  if (!password.isWellFormed()) {
    throw new ApiError(
      400,

      'INVALID_PASSWORD',

      'The password contains malformed Unicode.',
    );
  }

  const username = canonicalizeUsername(validation.data.username);

  /* Reject reserved identities. */

  if (isReservedUsername(username)) {
    throw usernameUnavailable();
  }

  /*
   * Avoid unnecessary expensive hashing
   * when the username is already occupied.
   */

  const existingUser = await userModel.exists({
    username,
  });

  if (existingUser) {
    throw usernameUnavailable();
  }

  /* Generate a real salted Argon2id hash. */

  const passwordHash = await hashPassword(password);

  try {
    const user = await userModel.create({
      username,

      passwordHash,
    });

    return toPublicUser(user);
  } catch (error) {
    /*
     * The preliminary availability check
     * cannot prevent concurrent registrations.
     *
     * MongoDB's unique index is authoritative.
     */

    if (error.code === 11000) {
      throw usernameUnavailable();
    }

    throw error;
  }
}
