import {
  ACCOUNT_ID,
  DEVICE_ID,
  MESSAGE_ID,
  PUBLIC_KEY,
  SIGNATURE,
  MESSAGE_TYPE,
  MESSAGE_MAX_TARGETS,
  INBOX_BATCH,
  exactFields,
  matches,
  validText,
  parseCiphertext,
  envelopeSignatureMessage,
  inboxSignatureMessage,
  pendingInboxSignatureMessage,
  inboxEventsSignatureMessage,
} from '@parallax/shared';
import {
  sendEncryptedMessage,
  fetchEncryptedInbox,
  acknowledgeEncryptedInbox,
  fetchPendingInbox,
} from '../api/conversationApi.js';
import { unreadCount, markDisplayedRead } from './unreadHistory.js';
import { HISTORY_LIMIT } from './encryptedHistory.js';
import { claimRetry, retryAfterFailure, retryState } from './deliveryRetry.js';

const MAX_INBOUND_ATTEMPTS = 3;
class InvalidDecryptedMessage extends Error {}

function sameDevice(a, b) {
  return (
    a.deviceId === b.deviceId && a.signingKey === b.signingKey && a.agreementKey === b.agreementKey
  );
}
function signatureBytes(value, length) {
  const result = Uint8Array.from(atob(value), (x) => x.charCodeAt(0));
  if (result.length !== length || btoa(String.fromCharCode(...result)).replace(/=+$/, '') !== value)
    throw new Error('Invalid device signature.');
  return result;
}
async function verifyEnvelope(signingKey, signature, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    signatureBytes(signingKey, 32),
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
  if (
    !(await crypto.subtle.verify(
      'Ed25519',
      key,
      signatureBytes(signature, 64),
      new TextEncoder().encode(message),
    ))
  )
    throw new Error('Message signature verification failed.');
}
function visibleRows(rows) {
  return rows.map((row) => {
    const { id, messageId, direction, text, createdAt, status } = row;
    const visible = { id, messageId, direction, text, createdAt, status };
    if (direction === 'in' && status === 'received' && row.unread === true) visible.unread = true;
    if (status === 'pending') {
      const { attempts, nextAt } = retryState(row);
      visible.autoAttempts = attempts;
      visible.retryAt = nextAt;
    }
    return visible;
  });
}
function assertConversation(conversation, identity) {
  if (
    !matches(ACCOUNT_ID, conversation?.id) ||
    !matches(ACCOUNT_ID, conversation?.peer?.id) ||
    conversation.peer.id === identity.accountId ||
    !conversation.peer.username
  )
    throw new Error('This conversation is unavailable.');
}
function capacity(rows) {
  if (rows.length >= HISTORY_LIMIT)
    throw new Error('Local history is full (500 messages). No messages were deleted.');
}

export function createEncryptedMessaging({
  machine,
  sdk,
  identity,
  sessionId,
  history,
  run,
  busy,
  checkIdentity,
  sign,
  verifiedDirectory,
  prepareDevice,
  now = Date.now,
  pendingLookup = fetchPendingInbox,
  transport = {
    send: sendEncryptedMessage,
    inbox: fetchEncryptedInbox,
    ack: acknowledgeEncryptedInbox,
  },
}) {
  const auth = { user: { id: identity.accountId }, session: { id: sessionId } };
  const requestFields = (conversation, signal) => ({
    sessionId,
    conversationId: conversation.id,
    signal,
  });
  async function actualDevice(peerId, device) {
    const actual = await machine.getDevice(
      new sdk.UserId('@' + peerId + ':parallax.invalid'),
      new sdk.DeviceId(device.deviceId),
    );
    if (
      !actual ||
      actual.isDeleted() ||
      actual.isBlacklisted() ||
      !actual.isLocallyTrusted() ||
      actual.ed25519Key?.toBase64() !== device.signingKey ||
      actual.curve25519Key?.toBase64() !== device.agreementKey
    ) {
      actual?.free?.();
      throw new Error('The recipient or sender device is not trusted.');
    }
    return actual;
  }
  function deviceSnapshot(device) {
    return {
      deviceId: device.deviceId,
      signingKey: device.signingKey,
      agreementKey: device.agreementKey,
    };
  }
  const deviceFields = ['deviceId', 'signingKey', 'agreementKey'];
  const targetFields = [...deviceFields, 'ciphertext', 'signature'];
  function validDevice(device) {
    return (
      matches(DEVICE_ID, device?.deviceId) &&
      matches(PUBLIC_KEY, device.signingKey) &&
      matches(PUBLIC_KEY, device.agreementKey)
    );
  }
  function validPlan(plan) {
    return (
      Array.isArray(plan) &&
      plan.length > 0 &&
      plan.length <= MESSAGE_MAX_TARGETS &&
      plan.every((device) => exactFields(device, deviceFields) && validDevice(device)) &&
      new Set(plan.map((device) => device.deviceId)).size === plan.length
    );
  }
  function pendingPlan(row) {
    const invalid = () => new Error('The saved pending message is invalid. Delivery was blocked.');
    if (
      row.direction !== 'out' ||
      row.status !== 'pending' ||
      !matches(MESSAGE_ID, row.messageId) ||
      row.id !== identity.deviceId + ':' + row.messageId ||
      !validText(row.text) ||
      !Array.isArray(row.targets) ||
      row.targets.length > MESSAGE_MAX_TARGETS ||
      !row.targets.every(
        (target) =>
          exactFields(target, targetFields) &&
          validDevice(target) &&
          matches(SIGNATURE, target.signature),
      ) ||
      new Set(row.targets.map((target) => target.deviceId)).size !== row.targets.length
    )
      throw invalid();
    // Older outbox records already contain the entire signed fan-out.
    const plan = Object.hasOwn(row, 'plannedTargets')
      ? row.plannedTargets
      : row.targets.map(deviceSnapshot);
    if (
      !validPlan(plan) ||
      row.targets.some((target) => !plan.some((device) => sameDevice(device, target)))
    )
      throw invalid();
    for (const target of row.targets)
      parseCiphertext(target.ciphertext, identity.keys.curve25519, target.agreementKey);
    return plan;
  }
  async function assertTrustedTargets(conversation, plan, signal) {
    const current = await verifiedDirectory(conversation, signal);
    if (plan.some((target) => !current.some((device) => sameDevice(device, target))))
      throw new Error('A device in this pending message is no longer verified. Retry is blocked.');
    for (const target of plan) {
      const actual = await actualDevice(conversation.peer.id, target);
      actual.free?.();
    }
    signal.throwIfAborted();
  }
  async function preparePending(conversation, rows, row, plan, signal) {
    for (const device of plan) {
      if (row.targets.some((target) => sameDevice(target, device))) continue;
      signal.throwIfAborted();
      await prepareDevice({ conversation, device, signal });
      signal.throwIfAborted();
      const actual = await actualDevice(conversation.peer.id, device);
      let target;
      try {
        signal.throwIfAborted();
        const ciphertext = await actual.encryptToDeviceEvent(MESSAGE_TYPE, {
          conversationId: conversation.id,
          messageId: row.messageId,
          senderAccountId: identity.accountId,
          senderDeviceId: identity.deviceId,
          recipientAccountId: conversation.peer.id,
          recipientDeviceId: device.deviceId,
          text: row.text,
        });
        parseCiphertext(ciphertext, identity.keys.curve25519, device.agreementKey);
        target = { ...deviceSnapshot(device), ciphertext };
        target.signature = await sign(
          envelopeSignatureMessage({
            conversationId: conversation.id,
            senderAccountId: identity.accountId,
            senderDeviceId: identity.deviceId,
            recipientAccountId: conversation.peer.id,
            messageId: row.messageId,
            target,
          }),
        );
        if (!matches(SIGNATURE, target.signature)) throw new Error('Invalid device signature.');
      } finally {
        actual.free?.();
      }
      row.targets.push(target);
      // Complete this write even if lock/cancellation was requested during encryption.
      // Never expose a partially prepared fan-out to the network.
      await history.write(conversation.id, rows);
      signal.throwIfAborted();
    }
  }
  async function postPending(conversation, rows, row, signal) {
    const plan = pendingPlan(row);
    await assertTrustedTargets(conversation, plan, signal);
    if (row.targets.length !== plan.length) {
      await preparePending(conversation, rows, row, plan, signal);
      pendingPlan(row);
      await assertTrustedTargets(conversation, plan, signal);
    }
    if (row.targets.length !== plan.length)
      throw new Error('The pending message is not fully prepared.');
    await checkIdentity(auth);
    signal.throwIfAborted();
    const createdAt = await transport.send({
      ...requestFields(conversation, signal),
      deviceId: identity.deviceId,
      messageId: row.messageId,
      targets: row.targets,
    });
    // Persist even during lock: the server may have accepted the message.
    // Until this write succeeds, storage keeps the exact signed pending envelopes.
    row.createdAt = createdAt;
    row.status = 'sent';
    delete row.targets;
    delete row.plannedTargets;
    delete row.deliveryRetry;
    delete row.pendingPeer;
    await history.write(conversation.id, rows);
  }
  async function deliverWithRecovery(conversation, rows, row, signal) {
    try {
      await postPending(conversation, rows, row, signal);
    } catch (error) {
      try {
        // Read the durable row rather than mutated in-memory progress. The last
        // write might have failed after encryption or server acceptance.
        const saved = await history.read(conversation.id);
        const pending = saved.find((item) => item.id === row.id && item.status === 'pending');
        if (pending) {
          pending.deliveryRetry = retryAfterFailure(pending, error, now(), signal.aborted);
          await history.write(conversation.id, saved);
        }
      } catch {
        // If scheduling cannot be persisted, fail closed. The claim already
        // disabled further automatic attempts; the user can still retry manually.
      }
      throw error;
    }
  }
  async function signInbox(conversation, action, values) {
    const issuedAt = Date.now();
    const signature = await sign(
      inboxSignatureMessage({
        action,
        accountId: identity.accountId,
        deviceId: identity.deviceId,
        sessionId,
        conversationId: conversation.id,
        issuedAt,
        values,
      }),
    );
    return {
      deviceId: identity.deviceId,
      issuedAt,
      signature,
      [action === 'read' ? 'senderDeviceIds' : 'ids']: values,
    };
  }
  // At most one authenticated plaintext may be awaiting a local storage commit.
  // It is scoped to this unlocked lease and must never be acknowledged until durable.
  let receiveCheckpoint = null;
  function completeReceived(row, text) {
    row.text = text;
    row.status = 'received';
    row.unread = true;
    delete row.receiveAttempts;
  }
  async function flushReceived() {
    if (!receiveCheckpoint) return;
    const { conversationId, id, signature, text } = receiveCheckpoint;
    const rows = await history.read(conversationId);
    const row = rows.find((item) => item.direction === 'in' && item.id === id);
    if (
      !row ||
      row.signature !== signature ||
      !['receiving', 'received'].includes(row.status) ||
      (row.status === 'received' && row.text !== text)
    )
      throw new Error('Pending receive checkpoint conflicts with local history.');
    if (row.status !== 'received') {
      completeReceived(row, text);
      await history.write(conversationId, rows);
    }
    receiveCheckpoint = null;
  }
  async function decryptIncoming(conversation, message, device, content) {
    // The outer signature, recipient binding and current SDK trust have already been checked.
    const events = await machine.receiveSyncChangesMsc4186(
      JSON.stringify([
        {
          sender: '@' + conversation.peer.id + ':parallax.invalid',
          type: 'm.room.encrypted',
          content,
        },
      ]),
      new sdk.DeviceLists(),
      new Map(),
    );
    try {
      if (events.length !== 1 || !(events[0] instanceof sdk.DecryptedToDeviceEvent))
        throw new Error('Olm message could not be decrypted.');
      const info = events[0].encryptionInfo;
      try {
        if (
          !info.isSenderVerified() ||
          info.senderCurve25519Key !== device.agreementKey ||
          info.senderDevice?.toString() !== device.deviceId ||
          info.sender.toString() !== '@' + conversation.peer.id + ':parallax.invalid'
        )
          throw new InvalidDecryptedMessage('The decrypted message sender is not verified.');
      } finally {
        info.free?.();
      }
      let event;
      try {
        event = JSON.parse(events[0].rawEvent);
      } catch {
        throw new InvalidDecryptedMessage('Invalid decrypted message.');
      }
      if (!event || typeof event !== 'object')
        throw new InvalidDecryptedMessage('Invalid decrypted message.');
      const value = event.content;
      if (
        event.type !== MESSAGE_TYPE ||
        event.sender !== '@' + conversation.peer.id + ':parallax.invalid' ||
        !exactFields(value, [
          'conversationId',
          'messageId',
          'senderAccountId',
          'senderDeviceId',
          'recipientAccountId',
          'recipientDeviceId',
          'text',
        ]) ||
        value.conversationId !== conversation.id ||
        value.messageId !== message.messageId ||
        value.senderAccountId !== conversation.peer.id ||
        value.senderDeviceId !== device.deviceId ||
        value.recipientAccountId !== identity.accountId ||
        value.recipientDeviceId !== identity.deviceId ||
        !validText(value.text)
      )
        throw new InvalidDecryptedMessage('Encrypted message scope did not match.');
      return value.text;
    } finally {
      events.forEach((event) => event.free?.());
    }
  }
  function knownEnvelope(conversation, m, devices) {
    if (
      !exactFields(m, [
        'id',
        'conversationId',
        'senderAccountId',
        'senderDeviceId',
        'recipientAccountId',
        'messageId',
        'createdAt',
        'target',
      ]) ||
      !matches(ACCOUNT_ID, m.id) ||
      m.conversationId !== conversation.id ||
      m.senderAccountId !== conversation.peer.id ||
      m.recipientAccountId !== identity.accountId ||
      !matches(DEVICE_ID, m.senderDeviceId) ||
      !matches(MESSAGE_ID, m.messageId) ||
      typeof m.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(m.createdAt)) ||
      !exactFields(m.target, [
        'deviceId',
        'signingKey',
        'agreementKey',
        'ciphertext',
        'signature',
      ]) ||
      m.target.deviceId !== identity.deviceId ||
      m.target.signingKey !== identity.keys.ed25519 ||
      m.target.agreementKey !== identity.keys.curve25519 ||
      !matches(SIGNATURE, m.target.signature)
    )
      throw new Error('Invalid encrypted inbox response.');
    const sender = devices.find((x) => x.deviceId === m.senderDeviceId);
    if (!sender) throw new Error('Message from an unverified sender was blocked.');
    return sender;
  }

  return {
    busy,
    async close() {
      // The owner waits for the active operation before closing. Best-effort final
      // persistence, then release plaintext even if storage remains unavailable.
      try {
        await flushReceived();
      } catch {
        // The ciphertext is still unacknowledged on the server.
      } finally {
        receiveCheckpoint = null;
      }
    },
    async cached(conversation) {
      assertConversation(conversation, identity);
      return visibleRows(await history.read(conversation.id));
    },
    // Local-only bounded discovery. No server directory scans or plaintext index.
    // A legacy row without a bound peer remains recoverable in its open chat.
    async pendingOutbound({ after = null, signal }) {
      signal.throwIfAborted();
      const page = await history.listIds(after);
      const pending = [];
      let unavailable = false;
      for (const id of page.ids) {
        signal.throwIfAborted();
        try {
          const rows = await history.read(id);
          const row = rows.find((item) => item.status === 'pending');
          if (!row || retryState(row).nextAt === null || !row.pendingPeer) continue;
          const conversation = { id, peer: row.pendingPeer };
          assertConversation(conversation, identity);
          if (!matches(MESSAGE_ID, row.messageId) || row.direction !== 'out')
            throw new Error('Invalid local outbox record.');
          pending.push({
            conversation,
            messageId: row.messageId,
            retryAt: retryState(row).nextAt,
          });
        } catch {
          // Keep other conversations progressing if one local history is damaged.
          unavailable = true;
        }
      }
      signal.throwIfAborted();
      return { pending, nextCursor: page.nextCursor, unavailable };
    },
    async unreadCount(conversation) {
      assertConversation(conversation, identity);
      return unreadCount(await history.read(conversation.id));
    },
    markRead({ conversation, displayedIds, signal: externalSignal }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        const rows = await history.read(conversation.id);
        signal.throwIfAborted();
        if (markDisplayedRead(rows, displayedIds)) await history.write(conversation.id, rows);
        return visibleRows(rows);
      }, externalSignal);
    },
    eventProof({ conversationId = null, signal: externalSignal }) {
      return run(async (signal) => {
        if (conversationId !== null && !matches(ACCOUNT_ID, conversationId))
          throw new Error('Invalid stream scope.');
        const deviceId = identity.deviceId;
        const issuedAt = now();
        const signature = await sign(
          inboxEventsSignatureMessage({
            accountId: identity.accountId,
            deviceId,
            sessionId,
            conversationId,
            issuedAt,
          }),
        );
        signal.throwIfAborted();
        return { deviceId, issuedAt, signature };
      }, externalSignal);
    },
    pendingConversations({ after = null, signal: externalSignal }) {
      return run(async (signal) => {
        if (after !== null && !matches(ACCOUNT_ID, after)) throw new Error('Invalid inbox cursor.');
        const issuedAt = now();
        const deviceId = identity.deviceId;
        const signature = await sign(
          pendingInboxSignatureMessage({
            accountId: identity.accountId,
            deviceId,
            sessionId,
            issuedAt,
            after,
          }),
        );
        signal.throwIfAborted();
        return pendingLookup({
          accountId: identity.accountId,
          sessionId,
          signal,
          fields: { deviceId, issuedAt, after, signature },
        });
      }, externalSignal);
    },
    send({ conversation, text, signal: externalSignal }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        if (!validText(text)) throw new Error('Enter a message of 1–2000 characters.');
        const rows = await history.read(conversation.id);
        if (rows.some((x) => x.status === 'pending'))
          throw new Error('Retry the pending message before sending another.');
        capacity(rows);
        const devices = await verifiedDirectory(conversation, signal);
        if (!devices.length || devices.length > MESSAGE_MAX_TARGETS)
          throw new Error('Verify at least one recipient device before sending.');
        const plannedTargets = devices.map(deviceSnapshot);
        if (!validPlan(plannedTargets))
          throw new Error('The verified recipient device list is invalid.');
        const messageId = crypto.randomUUID();
        const row = {
          id: identity.deviceId + ':' + messageId,
          messageId,
          direction: 'out',
          text,
          createdAt: new Date().toISOString(),
          status: 'pending',
          plannedTargets,
          pendingPeer: { id: conversation.peer.id, username: conversation.peer.username },
          targets: [],
          deliveryRetry: { attempts: 0, nextAt: null },
        };
        signal.throwIfAborted();
        rows.push(row);
        // Save the message and original recipient identities before any session preparation.
        // Retry reuses committed envelopes and encrypts only those still missing.
        await history.write(conversation.id, rows);
        await deliverWithRecovery(conversation, rows, row, signal);
        return visibleRows(rows);
      }, externalSignal);
    },
    retry({ conversation, signal: externalSignal, automatic = false, expectedMessageId }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        const rows = await history.read(conversation.id);
        const row = rows.find((x) => x.status === 'pending');
        if (!row) return visibleRows(rows);
        if (automatic && row.messageId !== expectedMessageId) return visibleRows(rows);
        if (row.pendingPeer && row.pendingPeer.id !== conversation.peer.id)
          throw new Error('The saved recipient identity does not match this conversation.');
        const claim = claimRetry(row, automatic, now());
        if (!claim) return visibleRows(rows);
        signal.throwIfAborted();
        row.deliveryRetry = claim;
        // Migrate older pending rows only after opening their actual conversation.
        row.pendingPeer = { id: conversation.peer.id, username: conversation.peer.username };
        await history.write(conversation.id, rows);
        await deliverWithRecovery(conversation, rows, row, signal);
        return visibleRows(rows);
      }, externalSignal);
    },
    discardPending({ conversation, signal: externalSignal }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        const rows = await history.read(conversation.id);
        signal.throwIfAborted();
        const retained = rows.filter((row) => row.status !== 'pending');
        await history.write(conversation.id, retained);
        return visibleRows(retained);
      }, externalSignal);
    },
    sync({ conversation, signal: externalSignal }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        // Recover a successful decryption whose history write failed, before
        // attempting any further SDK receive or requesting another inbox batch.
        await flushReceived();
        const rows = await history.read(conversation.id);
        const devices = await verifiedDirectory(conversation, signal);
        if (!devices.length) return { rows: visibleRows(rows), verified: 0, warning: '' };
        const fields = await signInbox(conversation, 'read', devices.map((x) => x.deviceId).sort());
        signal.throwIfAborted();
        const messages = await transport.inbox({ ...requestFields(conversation, signal), fields });
        const ack = new Set();
        let warning = '';
        for (const message of messages) {
          signal.throwIfAborted();
          const device = knownEnvelope(conversation, message, devices);
          const id = message.senderDeviceId + ':' + message.messageId;
          // Authenticate and validate every delivery, including redelivery, before ack.
          await verifyEnvelope(
            device.signingKey,
            message.target.signature,
            envelopeSignatureMessage(message),
          );
          const content = parseCiphertext(
            message.target.ciphertext,
            device.agreementKey,
            identity.keys.curve25519,
          );
          const actual = await actualDevice(conversation.peer.id, device);
          actual.free?.();
          signal.throwIfAborted();
          let row = rows.find((x) => x.id === id && x.direction === 'in');
          if (
            row &&
            (row.signature !== message.target.signature ||
              row.messageId !== message.messageId ||
              !['receiving', 'received', 'failed'].includes(row.status))
          )
            throw new Error('Conflicting message identifier. Delivery blocked.');
          if (row?.status === 'received') {
            if (!validText(row.text)) throw new Error('Invalid received history record.');
            ack.add(message.id);
            continue;
          }
          if (row?.status === 'failed') {
            warning =
              'Some encrypted messages could not be decrypted. Their ciphertext remains on the server.';
            continue;
          }
          if (!row) {
            capacity(rows);
            row = {
              id,
              messageId: message.messageId,
              direction: 'in',
              text: '',
              createdAt: message.createdAt,
              status: 'receiving',
              signature: message.target.signature,
              receiveAttempts: 0,
            };
            rows.push(row);
          }
          // Legacy receiving records have no attempt counter. Bound retries across reloads.
          const attempts = row.receiveAttempts ?? 0;
          if (!Number.isSafeInteger(attempts) || attempts < 0 || attempts > MAX_INBOUND_ATTEMPTS)
            throw new Error('Invalid inbound recovery record.');
          if (attempts === MAX_INBOUND_ATTEMPTS) {
            row.status = 'failed';
            await history.write(conversation.id, rows);
            warning =
              'Some encrypted messages could not be decrypted. Their ciphertext remains on the server.';
            continue;
          }
          row.receiveAttempts = attempts + 1;
          // Journal each attempt before the SDK can consume the Olm ciphertext.
          // If this fails, neither decrypt nor acknowledge.
          await history.write(conversation.id, rows);
          signal.throwIfAborted();
          let text;
          try {
            text = await decryptIncoming(conversation, message, device, content);
          } catch (error) {
            if (
              error instanceof InvalidDecryptedMessage ||
              row.receiveAttempts >= MAX_INBOUND_ATTEMPTS
            ) {
              row.status = 'failed';
              await history.write(conversation.id, rows);
              warning =
                'Some encrypted messages could not be decrypted. Their ciphertext remains on the server.';
            } else {
              warning = 'An encrypted message is awaiting recovery. Retrying on the next sync.';
            }
            continue;
          }
          receiveCheckpoint = {
            conversationId: conversation.id,
            id,
            signature: row.signature,
            text,
          };
          completeReceived(row, text);
          // Persist even if cancellation arrives during the SDK call. On a write
          // failure, keep the checkpoint in this unlocked lease for the next sync.
          await history.write(conversation.id, rows);
          receiveCheckpoint = null;
          ack.add(message.id);
        }
        signal.throwIfAborted();
        if (ack.size) {
          const fields = await signInbox(conversation, 'ack', [...ack]);
          await checkIdentity(auth);
          signal.throwIfAborted();
          await transport.ack({ ...requestFields(conversation, signal), fields });
        }
        return {
          rows: visibleRows(rows),
          verified: devices.length,
          warning,
          more: messages.length === INBOX_BATCH && ack.size > 0,
        };
      }, externalSignal);
    },
  };
}
