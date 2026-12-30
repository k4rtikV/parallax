import { getPeerDevices, requestPeerKeyChallenge, claimPeerKey } from '../api/conversationApi.js';
import { ensureCurrentIdentity } from '../api/authApi.js';
import { createEncryptedMessaging } from './encryptedMessaging.js';
import { createAccountDeviceTrust } from './accountDeviceTrust.js';

const ACCOUNT = /^[a-f0-9]{24}$/;
const DEVICE = /^[A-F0-9]{32}$/;
const DOMAIN = 'parallax:device-fingerprint:v1';
const CLAIM_DOMAIN = 'parallax:conversation-key-claim:v1';

function exact(value, keys) {
  return (
    value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((k) => Object.hasOwn(value, k))
  );
}
function bytes(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+$/.test(value))
    throw new Error('Invalid public key or signature.');
  const raw = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  if (raw.length !== length || btoa(String.fromCharCode(...raw)).replace(/=+$/, '') !== value)
    throw new Error('Invalid public key or signature.');
  return raw;
}
function canonical(value) {
  if (typeof value === 'string' || typeof value === 'boolean' || value === null)
    return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (!value || typeof value !== 'object') throw new Error('Invalid signed data.');
  return (
    '{' +
    Object.keys(value)
      .sort()
      .map((k) => JSON.stringify(k) + ':' + canonical(value[k]))
      .join(',') +
    '}'
  );
}
async function verifySigned(value, userId, deviceId, signingKey) {
  const keyId = 'ed25519:' + deviceId;
  if (!exact(value.signatures, [userId]) || !exact(value.signatures[userId], [keyId]))
    throw new Error('Invalid device signature.');
  const key = await crypto.subtle.importKey(
    'raw',
    bytes(signingKey, 32),
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
  const content = Object.fromEntries(
    Object.entries(value).filter(([k]) => k !== 'signatures' && k !== 'unsigned'),
  );
  if (
    !(await crypto.subtle.verify(
      'Ed25519',
      key,
      bytes(value.signatures[userId][keyId], 64),
      new TextEncoder().encode(canonical(content)),
    ))
  )
    throw new Error('Invalid device signature.');
}

function assertDevice(accountId, deviceId, signingKey, agreementKey) {
  if (
    typeof accountId !== 'string' ||
    !ACCOUNT.test(accountId) ||
    typeof deviceId !== 'string' ||
    !DEVICE.test(deviceId)
  )
    throw new Error('Invalid device identity.');
  if (bytes(signingKey, 32).every((x) => x === 0) || bytes(agreementKey, 32).every((x) => x === 0))
    throw new Error('Invalid device keys.');
}

export async function deviceFingerprint({ accountId, deviceId, signingKey, agreementKey }) {
  assertDevice(accountId, deviceId, signingKey, agreementKey);
  const payload = JSON.stringify([DOMAIN, accountId, deviceId, signingKey, agreementKey]);
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload)),
  );
  return Array.from(digest, (x) => x.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}
export function formatFingerprint(value) {
  return value.match(/.{1,8}/g)?.join(' ') ?? '';
}
export function normalizeFingerprint(value) {
  return typeof value === 'string' ? value.replace(/[\s-]/g, '').toUpperCase() : '';
}
export async function verifyPeerBundle(peerId, device) {
  const { deviceId, signingKey, agreementKey, deviceKeys: value } = device;
  assertDevice(peerId, deviceId, signingKey, agreementKey);
  const userId = '@' + peerId + ':parallax.invalid';
  if (
    !exact(value, ['user_id', 'device_id', 'algorithms', 'keys', 'signatures']) ||
    value.user_id !== userId ||
    value.device_id !== deviceId ||
    !exact(value.keys, ['ed25519:' + deviceId, 'curve25519:' + deviceId]) ||
    value.keys['ed25519:' + deviceId] !== signingKey ||
    value.keys['curve25519:' + deviceId] !== agreementKey ||
    !Array.isArray(value.algorithms) ||
    value.algorithms.length !== 2 ||
    !['m.olm.v1.curve25519-aes-sha2', 'm.megolm.v1.aes-sha2'].every((x) =>
      value.algorithms.includes(x),
    )
  )
    throw new Error('Invalid signed device identity.');
  await verifySigned(value, userId, deviceId, signingKey);
}
export async function verifyClaimedKey(peerId, device, claim) {
  const value = claim.signedKey;
  if (
    typeof claim.keyId !== 'string' ||
    !/^signed_curve25519:[A-Za-z0-9+/_=-]{1,128}$/.test(claim.keyId) ||
    !(
      exact(value, ['key', 'signatures']) ||
      (exact(value, ['key', 'signatures', 'fallback']) && value.fallback === false)
    ) ||
    value.key === device.agreementKey ||
    bytes(value.key, 32).every((x) => x === 0)
  )
    throw new Error('Invalid signed one-time key.');
  await verifySigned(value, '@' + peerId + ':parallax.invalid', device.deviceId, device.signingKey);
}
function pinKey(identity, peerId, deviceId) {
  if (
    !ACCOUNT.test(identity.accountId) ||
    !DEVICE.test(identity.deviceId) ||
    !ACCOUNT.test(peerId) ||
    !DEVICE.test(deviceId)
  )
    throw new Error('Invalid trust scope.');
  return (
    'parallax:peer-trust:v1:' + [identity.accountId, identity.deviceId, peerId, deviceId].join(':')
  );
}
function pinValue(device) {
  return JSON.stringify([device.signingKey, device.agreementKey]);
}
export function getPeerTrustStatus(identity, peerId, device, storage = globalThis.localStorage) {
  try {
    const pin = storage.getItem(pinKey(identity, peerId, device.deviceId));
    return pin === null ? 'unverified' : pin === pinValue(device) ? 'verified' : 'changed';
  } catch {
    return 'changed';
  }
}
function checkPin(identity, peerId, device, storage, allowNew = false) {
  const status = getPeerTrustStatus(identity, peerId, device, storage);
  if (status === 'changed' || (!allowNew && status !== 'verified'))
    throw new Error(
      'Device keys are not verified or have changed. Session preparation is blocked.',
    );
}
function sameDevice(a, b) {
  return (
    a.deviceId === b.deviceId && a.signingKey === b.signingKey && a.agreementKey === b.agreementKey
  );
}

async function loadDirectory({
  machine,
  sdk,
  identity,
  sessionId,
  conversation,
  device,
  signal,
  directory,
}) {
  const peerId = conversation.peer.id;
  if (peerId === identity.accountId) throw new Error('Invalid peer identity.');
  const fresh = await directory({
    accountId: identity.accountId,
    sessionId,
    conversationId: conversation.id,
    peerId,
    signal,
  });
  signal?.throwIfAborted();
  if (!fresh.some((item) => sameDevice(item, device)))
    throw new Error('The peer device is no longer registered or its keys changed.');
  for (const item of fresh) await verifyPeerBundle(peerId, item);
  signal?.throwIfAborted();
  const uid = '@' + peerId + ':parallax.invalid';
  const request = machine.queryKeysForUsers([new sdk.UserId(uid)]);
  try {
    await machine.markRequestAsSent(
      request.id,
      request.type,
      JSON.stringify({
        device_keys: {
          [uid]: Object.fromEntries(fresh.map((item) => [item.deviceId, item.deviceKeys])),
        },
        failures: {},
      }),
    );
  } finally {
    request.free?.();
  }
  signal?.throwIfAborted();
  const actual = await machine.getDevice(new sdk.UserId(uid), new sdk.DeviceId(device.deviceId));
  if (
    !actual ||
    actual.isDeleted() ||
    actual.isBlacklisted() ||
    actual.ed25519Key?.toBase64() !== device.signingKey ||
    actual.curve25519Key?.toBase64() !== device.agreementKey
  ) {
    actual?.free?.();
    throw new Error('The encryption engine rejected the device identity.');
  }
  return { actual, uid };
}

async function signClaim(machine, identity, message) {
  const signatures = await machine.sign(message);
  try {
    const signature = JSON.parse(signatures.asJSON())[identity.userId]?.[
      'ed25519:' + identity.deviceId
    ];
    bytes(signature, 64);
    return signature;
  } finally {
    signatures.free?.();
  }
}

function wantsTarget(request, uid, deviceId) {
  if (!request) return false;
  return JSON.parse(request.body).one_time_keys?.[uid]?.[deviceId] === 'signed_curve25519';
}

async function acknowledgeEmpty(machine, request) {
  if (request)
    await machine.markRequestAsSent(
      request.id,
      request.type,
      JSON.stringify({ one_time_keys: {}, failures: {} }),
    );
}

export function createPeerVerification({
  machine,
  sdk,
  identity,
  sessionId,
  storage = globalThis.localStorage,
  directory = getPeerDevices,
  challenge = requestPeerKeyChallenge,
  claimKey = claimPeerKey,
  checkIdentity = ensureCurrentIdentity,
  history,
  messageTransport,
}) {
  const auth = { user: { id: identity.accountId }, session: { id: sessionId } };
  let running = null;
  let closed = false;
  const shutdown = new AbortController();
  function run(operation, externalSignal) {
    if (closed || running)
      return Promise.reject(
        new Error('Encryption is locked or another verification operation is running.'),
      );
    const signal = externalSignal
      ? AbortSignal.any([externalSignal, shutdown.signal])
      : shutdown.signal;
    const task = Promise.resolve().then(async () => {
      signal.throwIfAborted();
      await checkIdentity(auth);
      signal.throwIfAborted();
      return operation(signal);
    });
    running = task;
    task
      .finally(() => {
        if (running === task) running = null;
      })
      .catch(() => {});
    return task;
  }
  const common = { machine, sdk, identity, sessionId, directory };
  async function prepareDevice({ conversation, device, signal }) {
    const peerId = conversation.peer.id;
    checkPin(identity, peerId, device, storage);
    const { actual, uid } = await loadDirectory({ ...common, conversation, device, signal });
    try {
      if (!actual.isLocallyTrusted())
        throw new Error(
          'The encryption engine does not trust this device. Forget and verify it again.',
        );
      let request = await machine.getMissingSessions([new sdk.UserId(uid)]);
      if (request) {
        let acknowledged = false;
        try {
          if (wantsTarget(request, uid, device.deviceId)) {
            const fields = {
              sourceDeviceId: identity.deviceId,
              targetDeviceId: device.deviceId,
              signingKey: device.signingKey,
              agreementKey: device.agreementKey,
            };
            const scope = JSON.stringify([
              conversation.id,
              peerId,
              device.deviceId,
              device.signingKey,
              device.agreementKey,
            ]);
            const options = {
              sessionId,
              conversationId: conversation.id,
              fields,
              peerId,
              signal,
            };
            const nonce = await challenge(options);
            signal.throwIfAborted();
            const message = JSON.stringify([
              CLAIM_DOMAIN,
              identity.accountId,
              identity.deviceId,
              sessionId,
              nonce,
              scope,
            ]);
            const signature = await signClaim(machine, identity, message);
            await checkIdentity(auth);
            signal.throwIfAborted();
            checkPin(identity, peerId, device, storage);
            const claim = await claimKey({ ...options, nonce, signature });
            await verifyClaimedKey(peerId, device, claim);
            signal.throwIfAborted();
            checkPin(identity, peerId, device, storage);
            // Never claim or import keys for unverified devices in the SDK's larger request.
            await machine.markRequestAsSent(
              request.id,
              request.type,
              JSON.stringify({
                one_time_keys: {
                  [uid]: { [device.deviceId]: { [claim.keyId]: claim.signedKey } },
                },
                failures: {},
              }),
            );
            acknowledged = true;
          }
        } finally {
          try {
            if (!acknowledged) await acknowledgeEmpty(machine, request);
          } finally {
            request.free?.();
          }
        }
      }
      request = await machine.getMissingSessions([new sdk.UserId(uid)]);
      try {
        if (wantsTarget(request, uid, device.deviceId))
          throw new Error('An outbound session could not be established.');
      } finally {
        try {
          await acknowledgeEmpty(machine, request);
        } finally {
          request?.free?.();
        }
      }
      await checkIdentity(auth);
      signal.throwIfAborted();
      checkPin(identity, peerId, device, storage);
      return true;
    } finally {
      actual.free?.();
    }
  }
  async function verifiedDirectory(conversation, signal) {
    const peerId = conversation.peer.id;
    const fresh = await directory({
      accountId: identity.accountId,
      sessionId,
      conversationId: conversation.id,
      peerId,
      signal,
    });
    for (const device of fresh) await verifyPeerBundle(peerId, device);
    const verified = fresh.filter(
      (device) => getPeerTrustStatus(identity, peerId, device, storage) === 'verified',
    );
    if (verified.length === 0) return [];
    // Import the complete fresh directory into the SDK once, not just the trusted subset.
    const uid = '@' + peerId + ':parallax.invalid';
    const request = machine.queryKeysForUsers([new sdk.UserId(uid)]);
    try {
      await machine.markRequestAsSent(
        request.id,
        request.type,
        JSON.stringify({
          device_keys: {
            [uid]: Object.fromEntries(fresh.map((device) => [device.deviceId, device.deviceKeys])),
          },
          failures: {},
        }),
      );
    } finally {
      request.free?.();
    }
    signal?.throwIfAborted();
    const trusted = [];
    for (const device of verified) {
      const actual = await machine.getDevice(
        new sdk.UserId(uid),
        new sdk.DeviceId(device.deviceId),
      );
      try {
        if (
          actual &&
          !actual.isDeleted() &&
          !actual.isBlacklisted() &&
          actual.isLocallyTrusted() &&
          actual.ed25519Key?.toBase64() === device.signingKey &&
          actual.curve25519Key?.toBase64() === device.agreementKey &&
          getPeerTrustStatus(identity, peerId, device, storage) === 'verified'
        )
          trusted.push(device);
      } finally {
        actual?.free?.();
      }
    }
    return trusted;
  }
  const messages = history
    ? createEncryptedMessaging({
        machine,
        sdk,
        identity,
        sessionId,
        history,
        run,
        busy: () => closed || Boolean(running),
        checkIdentity,
        sign: (message) => signClaim(machine, identity, message),
        verifiedDirectory,
        prepareDevice,
        transport: messageTransport,
      })
    : null;
  const deviceTrust = createAccountDeviceTrust({
    identity,
    sessionId,
    run,
    checkIdentity,
    sign: (message) => signClaim(machine, identity, message),
    fingerprint: deviceFingerprint,
  });
  return {
    deviceTrust,
    status(peerId, device) {
      return closed ? 'unverified' : getPeerTrustStatus(identity, peerId, device, storage);
    },
    verify({ conversation, device, fingerprint, signal: externalSignal }) {
      return run(async (signal) => {
        const peerId = conversation.peer.id;
        checkPin(identity, peerId, device, storage, true);
        const expected = await deviceFingerprint({ accountId: peerId, ...device });
        if (normalizeFingerprint(fingerprint) !== expected)
          throw new Error('The fingerprint does not match. Do not trust this device.');
        const { actual } = await loadDirectory({ ...common, conversation, device, signal });
        try {
          await checkIdentity(auth);
          signal.throwIfAborted();
          checkPin(identity, peerId, device, storage, true);
          await actual.setLocalTrust(sdk.LocalTrust.Verified);
          signal.throwIfAborted();
          storage.setItem(pinKey(identity, peerId, device.deviceId), pinValue(device));
          checkPin(identity, peerId, device, storage);
        } finally {
          actual.free?.();
        }
      }, externalSignal);
    },
    forget({ conversation, device, signal: externalSignal }) {
      return run(async (signal) => {
        const peerId = conversation.peer.id;
        // Remove the pin first; no session operations accept a device without it.
        signal.throwIfAborted();
        storage.removeItem(pinKey(identity, peerId, device.deviceId));
        const actual = await machine.getDevice(
          new sdk.UserId('@' + peerId + ':parallax.invalid'),
          new sdk.DeviceId(device.deviceId),
        );
        try {
          if (actual) await actual.setLocalTrust(sdk.LocalTrust.Unset);
        } finally {
          actual?.free?.();
        }
      }, externalSignal);
    },
    prepare({ conversation, device, signal: externalSignal }) {
      return run((signal) => prepareDevice({ conversation, device, signal }), externalSignal);
    },
    messages,
    async close() {
      closed = true;
      shutdown.abort();
      if (running) await running.catch(() => {});
      await messages?.close();
    },
  };
}
