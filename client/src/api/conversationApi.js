import { AuthApiError } from './authApi.js';
import { MESSAGE_ID, INBOX_BATCH, PENDING_SCAN_BATCH, matches } from '@parallax/shared';

const ID_PATTERN = /^[a-f0-9]{24}$/;
const SESSION_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const DEVICE_PATTERN = /^[A-F0-9]{32}$/;
const KEY_PATTERN = /^[A-Za-z0-9+/]{43}$/;

const ERRORS = {
  AUTHENTICATION_REQUIRED: 'Please sign in again.',
  SESSION_CHANGED: 'Your authenticated session has changed.',
  CONVERSATION_NOT_FOUND: 'This conversation is unavailable.',
  CONVERSATION_PEER_UNAVAILABLE: 'This user is unavailable.',
  INVALID_CONVERSATION_PEER: 'Choose a different valid account.',
  CONVERSATION_RATE_LIMITED: 'Too many conversation requests. Try again later.',
  INVALID_DEVICE_DIRECTORY: 'The registered keys could not be validated.',
  CRYPTO_PEER_KEYS_CHANGED:
    'The peer device keys changed or the device is unavailable. Refresh devices.',
  CRYPTO_NO_ONE_TIME_KEYS:
    'The peer has no available one-time keys. Ask them to unlock encryption again.',
  CRYPTO_PROOF_INVALID: 'The device proof was rejected. Unlock again and retry.',
  CRYPTO_CHALLENGE_INVALID: 'The device challenge expired. Retry session preparation.',
  CRYPTO_DEVICE_UNAUTHORIZED: 'Authorize this encryption device in Settings before messaging.',
  CRYPTO_DEVICE_NOT_FOUND: 'This encryption device is unavailable.',
  INVALID_MESSAGE: 'The encrypted message was rejected. Check the device and try again.',
  MESSAGE_ID_CONFLICT: 'The saved message conflicts with an existing message. Sending was blocked.',
  DATABASE_UNAVAILABLE: 'The conversation service is temporarily unavailable.',
};

function validId(value) {
  return typeof value === 'string' && ID_PATTERN.test(value);
}

function invalidResponse() {
  return new AuthApiError(
    502,
    'INVALID_CONVERSATION_RESPONSE',
    'The server returned invalid conversation information.',
  );
}

async function request(path, sessionId, payload, signal) {
  if (typeof sessionId !== 'string' || !SESSION_PATTERN.test(sessionId)) {
    throw new AuthApiError(409, 'SESSION_CHANGED', ERRORS.SESSION_CHANGED);
  }

  const timeout = AbortSignal.timeout(15000);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response;
  let data;

  try {
    response = await fetch('/api/conversations' + path, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: requestSignal,
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId, ...payload }),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new AuthApiError(0, 'NETWORK_ERROR', 'Unable to reach the conversation service.');
  }
  try {
    data = await response.json();
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted)
      throw new AuthApiError(0, 'NETWORK_ERROR', 'Unable to reach the conversation service.');
    if (response.ok) throw invalidResponse();
    // An upstream gateway may return HTML while unavailable.
    data = null;
  }
  if (!response.ok) {
    const code = data?.error?.code ?? 'REQUEST_FAILED';
    const error = new AuthApiError(
      response.status,
      code,
      Object.hasOwn(ERRORS, code) ? ERRORS[code] : 'The conversation request failed.',
    );
    const retryAfter = response.headers.get('Retry-After');
    if (retryAfter && /^\d+$/.test(retryAfter)) error.retryAfterMs = Number(retryAfter) * 1000;
    else if (retryAfter && Number.isFinite(Date.parse(retryAfter)))
      error.retryAfterMs = Math.max(0, Date.parse(retryAfter) - Date.now());
    throw error;
  }

  if (data?.sessionId !== sessionId)
    throw new AuthApiError(409, 'SESSION_CHANGED', ERRORS.SESSION_CHANGED);

  return data;
}

function validateConversation(value, accountId) {
  const peer = value?.peer;
  if (
    !validId(value?.id) ||
    !validId(peer?.id) ||
    peer.id === accountId ||
    (peer.username !== null &&
      (typeof peer.username !== 'string' || !/^_[a-z0-9.]{3,24}$/.test(peer.username))) ||
    typeof value.createdAt !== 'string' ||
    !Number.isFinite(Date.parse(value.createdAt))
  )
    throw invalidResponse();

  return {
    id: value.id,
    peer: { id: peer.id, username: peer.username },
    createdAt: value.createdAt,
  };
}

export async function openConversation({ accountId, sessionId, peerId, signal }) {
  if (!validId(peerId) || peerId === accountId)
    throw new AuthApiError(400, 'INVALID_CONVERSATION_PEER', ERRORS.INVALID_CONVERSATION_PEER);
  const data = await request('/open', sessionId, { peerId }, signal);
  const conversation = validateConversation(data.conversation, accountId);
  if (conversation.peer.id !== peerId || conversation.peer.username === null)
    throw invalidResponse();
  return conversation;
}

export async function listConversations({ accountId, sessionId, after = null, signal }) {
  if (after !== null && !validId(after)) throw invalidResponse();
  const data = await request('/list', sessionId, { after }, signal);
  if (!Array.isArray(data.conversations) || data.conversations.length > 50) throw invalidResponse();
  const conversations = data.conversations.map((value) => validateConversation(value, accountId));
  for (let i = 0; i < conversations.length; i++) {
    const previous = i === 0 ? after : conversations[i - 1].id;
    if (previous !== null && conversations[i].id <= previous) throw invalidResponse();
  }
  if (
    data.nextCursor !== null &&
    (!validId(data.nextCursor) ||
      conversations.length !== 50 ||
      data.nextCursor !== conversations.at(-1)?.id)
  )
    throw invalidResponse();
  return { conversations, nextCursor: data.nextCursor };
}

export async function fetchPendingInbox({ accountId, sessionId, fields, signal }) {
  const data = await request('/pending-inbox', sessionId, fields, signal);
  if (!Array.isArray(data.conversations) || data.conversations.length > PENDING_SCAN_BATCH)
    throw invalidResponse();
  const conversations = data.conversations.map((value) => validateConversation(value, accountId));
  for (let i = 0; i < conversations.length; i++) {
    const previous = i === 0 ? fields.after : conversations[i - 1].id;
    if (previous !== null && conversations[i].id <= previous) throw invalidResponse();
  }
  if (
    data.nextCursor !== null &&
    (!validId(data.nextCursor) ||
      (fields.after !== null && data.nextCursor <= fields.after) ||
      conversations.some((conversation) => conversation.id > data.nextCursor))
  )
    throw invalidResponse();
  return { conversations, nextCursor: data.nextCursor };
}

export async function getPeerDevices({ accountId, sessionId, conversationId, peerId, signal }) {
  if (!validId(conversationId) || !validId(peerId)) throw invalidResponse();

  const data = await request('/' + conversationId + '/devices', sessionId, {}, signal);
  const conversation = validateConversation(data.conversation, accountId);
  if (
    conversation.id !== conversationId ||
    conversation.peer.id !== peerId ||
    !conversation.peer.username ||
    !Array.isArray(data.devices) ||
    data.devices.length > 5
  )
    throw invalidResponse();

  const matrixUserId = '@' + peerId + ':parallax.invalid';
  const devices = data.devices.map((device) => {
    const id = device?.device_id;
    if (typeof id !== 'string' || !DEVICE_PATTERN.test(id) || device.user_id !== matrixUserId)
      throw invalidResponse();
    const signingKey = device.keys?.['ed25519:' + id];
    const agreementKey = device.keys?.['curve25519:' + id];
    if (
      typeof signingKey !== 'string' ||
      !KEY_PATTERN.test(signingKey) ||
      typeof agreementKey !== 'string' ||
      !KEY_PATTERN.test(agreementKey) ||
      !/^[A-Za-z0-9+/]{86}$/.test(device.signatures?.[matrixUserId]?.['ed25519:' + id] ?? '')
    )
      throw invalidResponse();

    return { deviceId: id, signingKey, agreementKey, deviceKeys: device };
  });
  if (new Set(devices.map((device) => device.deviceId)).size !== devices.length)
    throw invalidResponse();
  return devices;
}

export async function requestPeerKeyChallenge({ sessionId, conversationId, fields, signal }) {
  if (!validId(conversationId)) throw invalidResponse();
  const data = await request(
    '/' + conversationId + '/key-claim/challenge',
    sessionId,
    fields,
    signal,
  );
  if (typeof data.nonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(data.nonce))
    throw invalidResponse();
  return data.nonce;
}

export async function claimPeerKey({
  sessionId,
  conversationId,
  fields,
  peerId,
  nonce,
  signature,
  signal,
}) {
  if (!validId(conversationId)) throw invalidResponse();
  const data = await request(
    '/' + conversationId + '/key-claim',
    sessionId,
    { ...fields, nonce, signature },
    signal,
  );
  if (
    data.peerId !== peerId ||
    data.targetDeviceId !== fields.targetDeviceId ||
    typeof data.keyId !== 'string' ||
    !/^signed_curve25519:[A-Za-z0-9+/_=-]{1,128}$/.test(data.keyId) ||
    !data.signedKey ||
    typeof data.signedKey !== 'object' ||
    Array.isArray(data.signedKey)
  )
    throw invalidResponse();
  return { keyId: data.keyId, signedKey: data.signedKey };
}

export async function sendEncryptedMessage({
  sessionId,
  conversationId,
  deviceId,
  messageId,
  targets,
  signal,
}) {
  if (!validId(conversationId)) throw invalidResponse();
  const data = await request(
    '/' + conversationId + '/messages/send',
    sessionId,
    { deviceId, messageId, targets },
    signal,
  );
  if (
    data.messageId !== messageId ||
    !matches(MESSAGE_ID, data.messageId) ||
    typeof data.createdAt !== 'string' ||
    !Number.isFinite(Date.parse(data.createdAt))
  )
    throw invalidResponse();
  return data.createdAt;
}
export async function fetchEncryptedInbox({ sessionId, conversationId, fields, signal }) {
  if (!validId(conversationId)) throw invalidResponse();
  const data = await request('/' + conversationId + '/messages/inbox', sessionId, fields, signal);
  if (!Array.isArray(data.messages) || data.messages.length > INBOX_BATCH) throw invalidResponse();
  return data.messages;
}
export async function acknowledgeEncryptedInbox({ sessionId, conversationId, fields, signal }) {
  if (!validId(conversationId)) throw invalidResponse();
  const data = await request('/' + conversationId + '/messages/ack', sessionId, fields, signal);
  if (data.acknowledged !== true) throw invalidResponse();
}
