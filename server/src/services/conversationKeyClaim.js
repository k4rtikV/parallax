import { ApiError } from '../errors/ApiError.js';
import { createDeviceProofStore } from '../security/deviceProof.js';
import { getConversationDevices } from './conversationService.js';
import { claimCryptoKey } from './cryptoKeyInventory.js';

const DEVICE = /^[A-F0-9]{32}$/;
const KEY = /^[A-Za-z0-9+/]{43}$/;
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE = /^[A-Za-z0-9+/]{86}$/;
const DOMAIN = 'parallax:conversation-key-claim:v1';

export function buildClaimMessage({ accountId, deviceId, sessionId, nonce, fallbackId }) {
  return JSON.stringify([DOMAIN, accountId, deviceId, sessionId, nonce, fallbackId]);
}

function invalid() {
  return new ApiError(400, 'INVALID_KEY_CLAIM', 'The key claim request is invalid.');
}
function changed() {
  return new ApiError(
    409,
    'CRYPTO_PEER_KEYS_CHANGED',
    'The peer device keys have changed or the device is unavailable.',
  );
}

export function createConversationKeyClaimService(models) {
  const proofs = createDeviceProofStore({ buildMessage: buildClaimMessage });
  async function context({ accountId, sessionId, conversationId, body }) {
    const { sourceDeviceId, targetDeviceId, signingKey, agreementKey } = body;
    if (
      ![sourceDeviceId, targetDeviceId].every((x) => typeof x === 'string' && DEVICE.test(x)) ||
      ![signingKey, agreementKey].every((x) => typeof x === 'string' && KEY.test(x))
    )
      throw invalid();
    const directory = await getConversationDevices({ accountId, conversationId, ...models });
    const target = directory.devices.find((x) => x.device_id === targetDeviceId);
    if (
      !target ||
      target.keys['ed25519:' + targetDeviceId] !== signingKey ||
      target.keys['curve25519:' + targetDeviceId] !== agreementKey
    )
      throw changed();
    const source = await models.deviceModel
      .findOne({ userId: accountId, deviceId: sourceDeviceId, status: 'pending' })
      .select('signingKey')
      .lean();
    if (!source)
      throw new ApiError(404, 'CRYPTO_DEVICE_NOT_FOUND', 'The local device is unavailable.');
    await models.authorization?.assertSource(accountId, sourceDeviceId, source);
    const scope = { accountId, deviceId: sourceDeviceId, sessionId };
    const binding = JSON.stringify([
      conversationId,
      directory.conversation.peer.id,
      targetDeviceId,
      signingKey,
      agreementKey,
    ]);
    return {
      scope,
      binding,
      source,
      peerId: directory.conversation.peer.id,
      targetDeviceId,
      signingKey,
      agreementKey,
    };
  }
  async function challenge(args) {
    const { scope, binding } = await context(args);
    return { nonce: proofs.issue(scope, binding) };
  }
  async function claim(args) {
    const { nonce, signature } = args.body;
    if (
      typeof nonce !== 'string' ||
      !NONCE.test(nonce) ||
      typeof signature !== 'string' ||
      !SIGNATURE.test(signature)
    )
      throw invalid();
    const { scope, binding, source, peerId, targetDeviceId, signingKey, agreementKey } =
      await context(args);
    const proof = proofs.consume({
      scope,
      nonce,
      upload: 'null',
      signature,
      signingKey: source.signingKey,
    });
    if (proof.expectedFallbackId !== binding) throw changed();
    if (models.authorization?.enabled) {
      if (
        !(await models.authorization.activeAuthorizedIds(peerId, [targetDeviceId])).has(
          targetDeviceId,
        )
      )
        throw changed();
      await models.authorization.assertSource(scope.accountId, scope.deviceId, source);
    }
    const key = await claimCryptoKey({
      userId: peerId,
      deviceId: targetDeviceId,
      expectedKeys: { signingKey, agreementKey },
      model: models.deviceModel,
    });
    if (!key)
      throw new ApiError(
        409,
        'CRYPTO_NO_ONE_TIME_KEYS',
        'The peer has no available one-time keys. Ask them to unlock again.',
      );
    return { peerId, targetDeviceId, keyId: key.keyId, signedKey: key.signedKey };
  }
  return { challenge, claim };
}
