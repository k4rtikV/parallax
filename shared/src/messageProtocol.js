export const MESSAGE_TYPE = 'parallax.message.v1';
export const MESSAGE_MAX_CHARS = 2000;
export const MESSAGE_MAX_CIPHERTEXT = 24000;
export const MESSAGE_MAX_TARGETS = 5;
export const INBOX_BATCH = 20;
export const ACCOUNT_ID = /^[a-f0-9]{24}$/;
export const DEVICE_ID = /^[A-F0-9]{32}$/;
export const MESSAGE_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
export const PUBLIC_KEY = /^[A-Za-z0-9+/]{43}$/;
export const SIGNATURE = /^[A-Za-z0-9+/]{86}$/;

export function exactFields(value, fields) {
  return (
    !!value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}
export function matches(pattern, value) {
  return typeof value === 'string' && pattern.test(value);
}
export function validText(text) {
  return (
    typeof text === 'string' &&
    text.isWellFormed() &&
    text.trim().length > 0 &&
    Array.from(text).length <= MESSAGE_MAX_CHARS
  );
}
export function parseCiphertext(raw, senderAgreementKey, recipientAgreementKey) {
  if (typeof raw !== 'string' || raw.length > MESSAGE_MAX_CIPHERTEXT)
    throw new Error('Invalid ciphertext.');
  const value = JSON.parse(raw);
  const fields = ['algorithm', 'ciphertext', 'sender_key'];
  if (Object.hasOwn(value ?? {}, 'org.matrix.msgid')) fields.push('org.matrix.msgid');
  if (
    !exactFields(value, fields) ||
    value.algorithm !== 'm.olm.v1.curve25519-aes-sha2' ||
    !matches(PUBLIC_KEY, senderAgreementKey) ||
    !matches(PUBLIC_KEY, recipientAgreementKey) ||
    value.sender_key !== senderAgreementKey ||
    !exactFields(value.ciphertext, [recipientAgreementKey]) ||
    (Object.hasOwn(value, 'org.matrix.msgid') &&
      !matches(/^[A-Za-z0-9+/_=-]{1,128}$/, value['org.matrix.msgid']))
  )
    throw new Error('Invalid ciphertext identity.');
  const encrypted = value.ciphertext[recipientAgreementKey];
  if (
    !exactFields(encrypted, ['body', 'type']) ||
    ![0, 1].includes(encrypted.type) ||
    !matches(/^[A-Za-z0-9+/]+={0,2}$/, encrypted.body) ||
    encrypted.body.length < 64 ||
    encrypted.body.length > MESSAGE_MAX_CIPHERTEXT
  )
    throw new Error('Invalid Olm envelope.');
  return value;
}
export function envelopeSignatureMessage({
  conversationId,
  senderAccountId,
  senderDeviceId,
  recipientAccountId,
  messageId,
  target,
}) {
  return JSON.stringify([
    'parallax:message-envelope:v1',
    conversationId,
    senderAccountId,
    senderDeviceId,
    recipientAccountId,
    messageId,
    target.deviceId,
    target.signingKey,
    target.agreementKey,
    target.ciphertext,
  ]);
}
export function inboxSignatureMessage({
  action,
  accountId,
  deviceId,
  sessionId,
  conversationId,
  issuedAt,
  values,
}) {
  return JSON.stringify([
    'parallax:message-inbox:v1',
    action,
    accountId,
    deviceId,
    sessionId,
    conversationId,
    issuedAt,
    values,
  ]);
}

export const PENDING_SCAN_BATCH = 12;

export function pendingInboxSignatureMessage({ accountId, deviceId, sessionId, issuedAt, after }) {
  return JSON.stringify([
    'parallax:pending-inbox:v1',
    accountId,
    deviceId,
    sessionId,
    issuedAt,
    after,
  ]);
}

// Content-free live inbox hints require a device proof during enforcement.
// The proof is scoped to the current cookie session and stream selector.
export function inboxEventsSignatureMessage({
  accountId,
  deviceId,
  sessionId,
  conversationId,
  issuedAt,
}) {
  return JSON.stringify([
    'parallax:inbox-events:v1',
    accountId,
    deviceId,
    sessionId,
    conversationId,
    issuedAt,
  ]);
}
