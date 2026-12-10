import { z } from 'zod';

export const AUTH_LIMITS = Object.freeze({
  USERNAME_PREFIX: '_',
  USERNAME_MIN: 3,
  USERNAME_MAX: 24,
  PASSWORD_MIN: 15,
  PASSWORD_MAX: 128,
});

const USERNAME_PATTERN = /^_[a-zA-Z0-9.]+$/;

const PREFIX_LENGTH = AUTH_LIMITS.USERNAME_PREFIX.length;

export const usernameSchema = z
  .string()
  .trim()
  .min(AUTH_LIMITS.USERNAME_MIN + PREFIX_LENGTH, {
    error: 'Use at least 3 characters after the underscore.',
  })
  .max(AUTH_LIMITS.USERNAME_MAX + PREFIX_LENGTH, {
    error: 'Use at most 24 characters after the underscore.',
  })
  .regex(USERNAME_PATTERN, {
    error: 'Start with one underscore, then use only letters, numbers and periods.',
  });

function characterCount(value) {
  return Array.from(value).length;
}

export const loginPasswordSchema = z
  .string()
  .min(1, {
    error: 'Password is required.',
  })
  .refine((value) => characterCount(value) <= AUTH_LIMITS.PASSWORD_MAX, {
    error: 'Password cannot exceed 128 characters.',
  });

export const signupPasswordSchema = loginPasswordSchema.refine(
  (value) => characterCount(value) >= AUTH_LIMITS.PASSWORD_MIN,
  {
    error: 'Password must contain at least 15 characters.',
  },
);

export const loginSchema = z.strictObject({
  username: usernameSchema,
  password: loginPasswordSchema,
});

export const signupSchema = z.strictObject({
  username: usernameSchema,
  password: signupPasswordSchema,
});

export function normalizeUsername(username) {
  return usernameSchema.parse(username).toLowerCase();
}
