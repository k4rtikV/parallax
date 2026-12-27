import { loginSchema, signupSchema } from '@parallax/shared';

import User, { toPublicUser, USER_STATUS } from '../models/User.js';

import { canonicalizeUsername, isReservedUsername } from '../security/usernamePolicy.js';

import { hashPassword, verifyPassword } from '../security/passwordService.js';

import { consumeAccountLoginAttempt } from './throttleService.js';

import { ApiError } from '../errors/ApiError.js';
import { initialDeviceTrust } from '../security/deviceTrustPolicy.js';

/*
 * A valid Argon2id hash generated specifically
 * for dummy verification.
 *
 * This is not an actual account credential.
 * It uses the same cost configuration as our
 * real password hashes.
 */

const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$ra5oWEuLPhMt2FFqc+Z6OQ$CAJJoOtG36l8UVan5eGzLT60zdHO4MfNffEkjXBUE6U';

function usernameUnavailable() {
  return new ApiError(
    409,

    'USERNAME_UNAVAILABLE',

    'This username is unavailable.',
  );
}

function invalidLogin() {
  return new ApiError(
    401,

    'INVALID_CREDENTIALS',

    'Incorrect username or password.',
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

  if (isReservedUsername(username)) {
    throw usernameUnavailable();
  }

  const existingUser = await userModel.exists({
    username,
  });

  if (existingUser) {
    throw usernameUnavailable();
  }

  const passwordHash = await hashPassword(password);

  try {
    const user = await userModel.create({
      username,

      passwordHash,
      deviceTrust: initialDeviceTrust(),
    });

    return toPublicUser(user);
  } catch (error) {
    if (error.code === 11000) {
      throw usernameUnavailable();
    }

    throw error;
  }
}

/* ========================================
   VERIFY ACCOUNT CREDENTIALS
   ======================================== */

export async function authenticateAccount(
  payload,

  userModel = User,

  throttleModel,
) {
  const validation = loginSchema.safeParse(payload);

  if (!validation.success || !validation.data.password.isWellFormed()) {
    throw invalidLogin();
  }

  const { password } = validation.data;

  const username = canonicalizeUsername(validation.data.username);

  await consumeAccountLoginAttempt(
    username,

    throttleModel,
  );

  const user = await userModel
    .findOne({
      username,
    })
    .select('+passwordHash');

  /*
   * Always perform a costly verification for
   * syntactically valid, permitted attempts.
   *
   * Unknown usernames must not receive an
   * immediate response that reveals absence.
   */

  const passwordHash = user?.passwordHash ?? DUMMY_PASSWORD_HASH;

  const validPassword = await verifyPassword(
    passwordHash,

    password,
  );

  if (!user || !validPassword || user.status !== USER_STATUS.ACTIVE) {
    throw invalidLogin();
  }

  return toPublicUser(user);
}
