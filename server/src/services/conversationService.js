import { USER_STATUS } from '../models/User.js';
import { CRYPTO_DEVICE_LIMIT } from '../models/CryptoDevice.js';
import { ApiError } from '../errors/ApiError.js';
import { authorizedIds } from './deviceAuthorization.js';
import { validateDeviceIdentity } from '../security/matrixKeyValidation.js';

export const CONVERSATION_PAGE_SIZE = 50;
const ID_PATTERN = /^[a-f0-9]{24}$/;

export function isAccountOrConversationId(value) {
  return typeof value === 'string' && ID_PATTERN.test(value);
}

function unavailable() {
  return new ApiError(404, 'CONVERSATION_NOT_FOUND', 'The requested conversation is unavailable.');
}

function unavailablePeer() {
  return new ApiError(404, 'CONVERSATION_PEER_UNAVAILABLE', 'This user is unavailable.');
}

function ownedBy(accountId) {
  return { $or: [{ participantA: accountId }, { participantB: accountId }] };
}

function peerIdOf(conversation, accountId) {
  const a = String(conversation.participantA);
  const b = String(conversation.participantB);
  if (a === accountId) return b;
  if (b === accountId) return a;
  throw unavailable();
}

function toConversation(conversation, accountId, peer) {
  return {
    id: String(conversation._id),
    peer: {
      id: peerIdOf(conversation, accountId),
      username: peer?.username ?? null,
    },
    createdAt: conversation.createdAt,
  };
}

export async function openDirectConversation({ accountId, peerId, userModel, conversationModel }) {
  if (!isAccountOrConversationId(peerId) || peerId === accountId) {
    throw new ApiError(400, 'INVALID_CONVERSATION_PEER', 'Choose a different valid account.');
  }
  const peer = await userModel
    .findOne({ _id: peerId, status: USER_STATUS.ACTIVE })
    .select('_id username')
    .lean();
  if (!peer) throw unavailablePeer();

  const [participantA, participantB] = [accountId, peerId].sort();
  const pair = { participantA, participantB };

  let conversation = await conversationModel.findOne(pair);
  if (!conversation) {
    try {
      conversation = await conversationModel.create(pair);
    } catch (error) {
      if (error.code !== 11000) throw error;
      conversation = await conversationModel.findOne(pair);
      if (!conversation) throw error;
    }
  }

  return toConversation(conversation, accountId, peer);
}

export async function listDirectConversations({ accountId, after, userModel, conversationModel }) {
  const filter = ownedBy(accountId);
  if (after !== null) filter._id = { $gt: after };

  const found = await conversationModel
    .find(filter)
    .sort({ _id: 1 })
    .limit(CONVERSATION_PAGE_SIZE + 1)
    .lean();
  const page = found.slice(0, CONVERSATION_PAGE_SIZE);
  const peers = await userModel
    .find({
      _id: { $in: page.map((conversation) => peerIdOf(conversation, accountId)) },
      status: USER_STATUS.ACTIVE,
    })
    .select('_id username')
    .lean();
  const byId = new Map(peers.map((peer) => [String(peer._id), peer]));

  return {
    conversations: page.map((conversation) =>
      toConversation(conversation, accountId, byId.get(peerIdOf(conversation, accountId))),
    ),
    nextCursor: found.length > CONVERSATION_PAGE_SIZE ? String(page.at(-1)._id) : null,
  };
}

// Resolve only owned conversations. Pending inbox discovery never returns
// another account's conversation, even if an inconsistent message exists.
export async function resolveOwnedConversations({ accountId, ids, userModel, conversationModel }) {
  if (!ids.length) return [];
  const conversations = await conversationModel
    .find({ _id: { $in: ids }, ...ownedBy(accountId) })
    .sort({ _id: 1 })
    .lean();
  const peers = await userModel
    .find({
      _id: { $in: conversations.map((conversation) => peerIdOf(conversation, accountId)) },
      status: USER_STATUS.ACTIVE,
    })
    .select('_id username')
    .lean();
  const byId = new Map(peers.map((peer) => [String(peer._id), peer]));
  return conversations.map((conversation) =>
    toConversation(conversation, accountId, byId.get(peerIdOf(conversation, accountId))),
  );
}

/*
 * Return signed public device identity bundles for the other participant only.
 * Registration does not establish trust. No one-time or fallback keys are
 * returned or consumed here.
 */
export async function getConversationDevices({
  accountId,
  conversationId,
  userModel,
  conversationModel,
  deviceModel,
  authorization,
}) {
  const conversation = await conversationModel
    .findOne({ _id: conversationId, ...ownedBy(accountId) })
    .lean();
  if (!conversation) throw unavailable();

  const peerId = peerIdOf(conversation, accountId);
  const peer = await userModel
    .findOne({ _id: peerId, status: USER_STATUS.ACTIVE })
    .select(authorization?.enabled ? '_id username +deviceTrust' : '_id username')
    .lean();
  if (!peer) throw unavailablePeer();

  const allowed = authorization?.enabled ? authorizedIds(peer.deviceTrust) : null;
  if (allowed?.length === 0)
    return { conversation: toConversation(conversation, accountId, peer), devices: [] };
  const records = await deviceModel
    .find({ userId: peerId, status: 'pending', ...(allowed ? { deviceId: { $in: allowed } } : {}) })
    .select('deviceId matrixUserId signingKey agreementKey status +deviceKeys')
    .sort({ deviceId: 1 })
    .limit(CRYPTO_DEVICE_LIMIT + 1)
    .lean();
  if (records.length > CRYPTO_DEVICE_LIMIT)
    throw new ApiError(
      500,
      'INVALID_DEVICE_DIRECTORY',
      'The device directory could not be validated.',
    );

  const devices = records
    .filter((record) => !allowed || allowed.includes(record.deviceId))
    .map((record) => {
      try {
        if (record.status !== 'pending' || typeof record.deviceKeys !== 'string')
          throw new Error('Invalid device record');
        const deviceKeys = JSON.parse(record.deviceKeys);
        const checked = validateDeviceIdentity({
          accountId: peerId,
          deviceId: record.deviceId,
          deviceKeys,
        });
        if (
          checked.matrixUserId !== record.matrixUserId ||
          checked.signingKey !== record.signingKey ||
          checked.agreementKey !== record.agreementKey
        ) {
          throw new Error('Device key mismatch');
        }
        return deviceKeys;
      } catch {
        throw new ApiError(
          500,
          'INVALID_DEVICE_DIRECTORY',
          'The device directory could not be validated.',
        );
      }
    });

  if (new Set(devices.map((device) => device.device_id)).size !== devices.length) {
    throw new ApiError(
      500,
      'INVALID_DEVICE_DIRECTORY',
      'The device directory could not be validated.',
    );
  }

  return { conversation: toConversation(conversation, accountId, peer), devices };
}
