import test from 'node:test';
import assert from 'node:assert/strict';
import * as sdk from '@matrix-org/matrix-sdk-crypto-wasm';
import {
  createPeerVerification,
  deviceFingerprint,
  formatFingerprint,
  verifyPeerBundle,
  verifyClaimedKey,
} from '../src/crypto/peerVerification.js';
import { buildClaimMessage } from '../../server/src/services/conversationKeyClaim.js';
import { verifyMaintenanceSignature } from '../../server/src/security/deviceProof.js';

const accountId = '0123456789abcdef01234567';
const peerId = '0123456789abcdef01234568';
const sessionId = '01234567-1234-4123-8123-0123456789ab';
const conversation = { id: '1123456789abcdef01234567', peer: { id: peerId } };

async function makeDevice(accountId, deviceId) {
  const userId = '@' + accountId + ':parallax.invalid';
  const machine = await sdk.OlmMachine.initialize(
    new sdk.UserId(userId),
    new sdk.DeviceId(deviceId),
  );
  const requests = await machine.outgoingRequests();
  const request = requests.find((x) => x.type === sdk.RequestType.KeysUpload);
  const upload = JSON.parse(request.body);
  await machine.markRequestAsSent(
    request.id,
    request.type,
    JSON.stringify({ one_time_key_counts: { signed_curve25519: 50 } }),
  );
  requests.forEach((x) => x.free?.());
  const device = {
    deviceId,
    signingKey: upload.device_keys.keys['ed25519:' + deviceId],
    agreementKey: upload.device_keys.keys['curve25519:' + deviceId],
    deviceKeys: upload.device_keys,
  };
  const identity = {
    accountId,
    deviceId,
    userId,
    keys: { ed25519: device.signingKey, curve25519: device.agreementKey },
  };
  return { machine, device, identity, upload };
}

test('real WASM verifies independent devices and prepares only a fingerprint-pinned Olm session', async () => {
  await sdk.initAsync();
  const a = await makeDevice(accountId, 'A'.repeat(32));
  const b = await makeDevice(peerId, 'B'.repeat(32));
  const c = await makeDevice(peerId, 'C'.repeat(32));
  const map = new Map();
  const storage = {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => map.set(k, v),
    removeItem: (k) => map.delete(k),
  };
  let claims = 0;
  let devices = [b.device, c.device];
  const nonce = 'N'.repeat(43);
  const claimKey = async ({ fields, signature }) => {
    assert.equal(fields.sourceDeviceId, a.identity.deviceId);
    assert.equal(fields.targetDeviceId, b.identity.deviceId);
    assert.equal(fields.signingKey, b.device.signingKey);
    const fallbackId = JSON.stringify([
      conversation.id,
      peerId,
      fields.targetDeviceId,
      fields.signingKey,
      fields.agreementKey,
    ]);
    verifyMaintenanceSignature({
      signingKey: a.device.signingKey,
      signature,
      message: buildClaimMessage({
        accountId,
        deviceId: a.identity.deviceId,
        sessionId,
        nonce,
        fallbackId,
      }),
    });
    const [keyId, signedKey] = Object.entries(b.upload.one_time_keys)[claims++];
    return { keyId, signedKey };
  };
  const peers = createPeerVerification({
    machine: a.machine,
    sdk,
    identity: a.identity,
    sessionId,
    storage,
    directory: async () => devices,
    challenge: async () => nonce,
    claimKey,
    checkIdentity: async () => {},
  });
  try {
    await verifyPeerBundle(peerId, b.device);
    const corrupt = structuredClone(b.device);
    corrupt.deviceKeys.signatures[b.identity.userId]['ed25519:' + b.device.deviceId] = 'A'.repeat(
      86,
    );
    await assert.rejects(verifyPeerBundle(peerId, corrupt));
    const badKey = Object.entries(b.upload.one_time_keys)[0];
    await assert.rejects(
      verifyClaimedKey(peerId, c.device, { keyId: badKey[0], signedKey: badKey[1] }),
    );
    const fp = await deviceFingerprint({ accountId: peerId, ...b.device });
    const otherFp = await deviceFingerprint({ accountId: peerId, ...c.device });
    assert.notEqual(fp, otherFp);
    assert.equal(fp.length, 64);
    await assert.rejects(peers.prepare({ conversation, device: b.device }), /not verified/);
    await assert.rejects(
      peers.verify({ conversation, device: b.device, fingerprint: otherFp }),
      /does not match/,
    );
    assert.equal(peers.status(peerId, b.device), 'unverified');
    assert.equal(claims, 0);
    await peers.verify({ conversation, device: b.device, fingerprint: formatFingerprint(fp) });
    assert.equal(peers.status(peerId, b.device), 'verified');
    assert.equal(peers.status(peerId, c.device), 'unverified');
    assert.equal(await peers.prepare({ conversation, device: b.device }), true);
    assert.equal(claims, 1);
    const trusted = await a.machine.getDevice(
      new sdk.UserId(b.identity.userId),
      new sdk.DeviceId(b.device.deviceId),
    );
    const untrusted = await a.machine.getDevice(
      new sdk.UserId(c.identity.userId),
      new sdk.DeviceId(c.device.deviceId),
    );
    assert.equal(trusted.isLocallyTrusted(), true);
    assert.equal(untrusted.isLocallyTrusted(), false);
    // Prove that an actual outbound ciphertext can be produced by the SDK.
    const encrypted = JSON.parse(
      await trusted.encryptToDeviceEvent('parallax.test', { test: 'session-check' }),
    );
    assert.equal(encrypted.algorithm, 'm.olm.v1.curve25519-aes-sha2');
    assert.ok(encrypted.ciphertext[b.device.agreementKey]);
    assert.equal(JSON.stringify(encrypted).includes('session-check'), false);
    const query = b.machine.queryKeysForUsers([new sdk.UserId(a.identity.userId)]);
    await b.machine.markRequestAsSent(
      query.id,
      query.type,
      JSON.stringify({
        device_keys: { [a.identity.userId]: { [a.device.deviceId]: a.device.deviceKeys } },
        failures: {},
      }),
    );
    query.free();
    const sender = await b.machine.getDevice(
      new sdk.UserId(a.identity.userId),
      new sdk.DeviceId(a.device.deviceId),
    );
    await sender.setLocalTrust(sdk.LocalTrust.Verified);
    sender.free();
    const events = await b.machine.receiveSyncChanges(
      JSON.stringify([{ sender: a.identity.userId, type: 'm.room.encrypted', content: encrypted }]),
      new sdk.DeviceLists(),
      new Map([['signed_curve25519', 49]]),
    );
    assert.ok(events[0] instanceof sdk.DecryptedToDeviceEvent);
    const decrypted = JSON.parse(events[0].rawEvent);
    assert.equal(decrypted.type, 'parallax.test');
    assert.equal(decrypted.content.test, 'session-check');
    events.forEach((event) => event.free());
    trusted.free();
    untrusted.free();
    assert.equal(await peers.prepare({ conversation, device: b.device }), true);
    assert.equal(claims, 1);
    // Retired or missing device cannot use the previous pin to claim more keys.
    devices = [c.device];
    await assert.rejects(peers.prepare({ conversation, device: b.device }), /no longer registered/);
    assert.equal(claims, 1);
    devices = [b.device, c.device];
    assert.equal(peers.status(peerId, { ...b.device, signingKey: c.device.signingKey }), 'changed');
    await peers.forget({ conversation, device: b.device });
    assert.equal(peers.status(peerId, b.device), 'unverified');
    await assert.rejects(peers.prepare({ conversation, device: b.device }), /not verified/);
  } finally {
    await peers.close();
    a.machine.close();
    b.machine.close();
    c.machine.close();
  }
});
