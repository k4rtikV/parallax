import { randomBytes } from 'node:crypto';

import argon2 from 'argon2';

import { loginPasswordSchema, signupPasswordSchema } from '@parallax/shared';

import { ApiError } from '../errors/ApiError.js';

/* ========================================
   PASSWORD HASHING POLICY
   ======================================== */

export const PASSWORD_HASH_POLICY = Object.freeze({
  memoryCost: 65536,

  timeCost: 3,

  parallelism: 1,

  hashLength: 32,

  saltLength: 16,

  maxConcurrentOperations: 2,
});

/*
 * Accept only our currently supported
 * encoded Argon2id configuration.
 *
 * Future parameter upgrades will require
 * explicit support for previous versions.
 */

const SUPPORTED_HASH_PATTERN =
  /^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/;

let activeOperations = 0;

/* ========================================
   HASHING CONCURRENCY CONTROL
   ======================================== */

async function withHashingSlot(operation) {
  if (activeOperations >= PASSWORD_HASH_POLICY.maxConcurrentOperations) {
    throw new ApiError(
      503,

      'HASHING_BUSY',

      'Authentication is temporarily busy. Please try again.',
    );
  }

  activeOperations += 1;

  try {
    return await operation();
  } finally {
    activeOperations -= 1;
  }
}

/* ========================================
   PASSWORD INPUT VALIDATION
   ======================================== */

function isValidPassword(password, schema) {
  return (
    typeof password === 'string' && password.isWellFormed() && schema.safeParse(password).success
  );
}

/* ========================================
   GENERATE PASSWORD HASH
   ======================================== */

export async function hashPassword(password) {
  if (!isValidPassword(password, signupPasswordSchema)) {
    throw new ApiError(
      400,

      'INVALID_PASSWORD',

      'The password does not meet the required format.',
    );
  }

  return withHashingSlot(async () => {
    const salt = randomBytes(PASSWORD_HASH_POLICY.saltLength);

    return argon2.hash(password, {
      type: argon2.argon2id,

      version: 0x13,

      memoryCost: PASSWORD_HASH_POLICY.memoryCost,

      timeCost: PASSWORD_HASH_POLICY.timeCost,

      parallelism: PASSWORD_HASH_POLICY.parallelism,

      hashLength: PASSWORD_HASH_POLICY.hashLength,

      salt,
    });
  });
}

/* ========================================
   VERIFY PASSWORD
   ======================================== */

export async function verifyPassword(passwordHash, password) {
  if (typeof passwordHash !== 'string' || !SUPPORTED_HASH_PATTERN.test(passwordHash)) {
    throw new Error('Unsupported stored password hash format.');
  }

  if (!isValidPassword(password, loginPasswordSchema)) {
    return false;
  }

  return withHashingSlot(() => argon2.verify(passwordHash, password));
}
