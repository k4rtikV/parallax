// Offline, development-only account-root migration. This is deliberately
// domain-separated from all online device-trust and key-maintenance requests.
export const DEVICE_MIGRATION_DOMAIN = 'parallax:legacy-device-migration:v1';
export const DEVICE_MIGRATION_TTL_MS = 10 * 60 * 1000;

const FIELDS = [
  'version',
  'database',
  'accountId',
  'username',
  'deviceId',
  'fingerprint',
  'nonce',
  'issuedAt',
  'expiresAt',
];

export function validDeviceMigrationChallenge(value, now = Date.now()) {
  return (
    value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === FIELDS.length &&
    FIELDS.every((field) => Object.hasOwn(value, field)) &&
    value.version === 1 &&
    typeof value.database === 'string' &&
    /^[a-zA-Z0-9_-]{1,63}$/.test(value.database) &&
    typeof value.accountId === 'string' &&
    /^[a-f0-9]{24}$/.test(value.accountId) &&
    typeof value.username === 'string' &&
    /^_[a-z0-9.]{3,24}$/.test(value.username) &&
    typeof value.deviceId === 'string' &&
    /^[A-F0-9]{32}$/.test(value.deviceId) &&
    typeof value.fingerprint === 'string' &&
    /^[A-F0-9]{64}$/.test(value.fingerprint) &&
    typeof value.nonce === 'string' &&
    /^[A-Za-z0-9_-]{43}$/.test(value.nonce) &&
    Number.isSafeInteger(value.issuedAt) &&
    value.issuedAt > 0 &&
    Number.isSafeInteger(value.expiresAt) &&
    value.expiresAt - value.issuedAt === DEVICE_MIGRATION_TTL_MS &&
    value.issuedAt <= now &&
    now < value.expiresAt
  );
}

export function deviceMigrationSignatureMessage(challenge) {
  return JSON.stringify([DEVICE_MIGRATION_DOMAIN, ...FIELDS.map((field) => challenge[field])]);
}
