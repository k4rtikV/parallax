import { usernameSchema, normalizeUsername } from '@parallax/shared';

const RESERVED_USERNAMES = new Set([
  '_admin',
  '_administrator',
  '_system',
  '_support',
  '_security',
  '_moderator',
  '_root',
  '_parallax',
  '_official',
  '_help',
]);

export function isReservedUsername(value) {
  const result = usernameSchema.safeParse(value);

  if (!result.success) {
    return false;
  }

  return RESERVED_USERNAMES.has(normalizeUsername(result.data));
}

export function canonicalizeUsername(value) {
  return normalizeUsername(value);
}

export function isCanonicalRegistrableUsername(value) {
  const result = usernameSchema.safeParse(value);

  if (!result.success) {
    return false;
  }

  const canonical = normalizeUsername(result.data);

  return value === canonical && !RESERVED_USERNAMES.has(canonical);
}
