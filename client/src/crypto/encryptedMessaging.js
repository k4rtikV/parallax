import {
  ACCOUNT_ID,
  DEVICE_ID,
  MESSAGE_ID,
  SIGNATURE,
  MESSAGE_TYPE,
  MESSAGE_MAX_TARGETS,
  exactFields,
  matches,
  validText,
  parseCiphertext,
  envelopeSignatureMessage,
  inboxSignatureMessage,
} from '@parallax/shared';
import {
  sendEncryptedMessage,
  fetchEncryptedInbox,
  acknowledgeEncryptedInbox,
} from '../api/conversationApi.js';
import { HISTORY_LIMIT } from './encryptedHistory.js';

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
  return rows.map(({ id, messageId, direction, text, createdAt, status }) => ({
    id,
    messageId,
    direction,
    text,
    createdAt,
    status,
  }));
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
  async function postPending(conversation, rows, row, signal) {
    const current = await verifiedDirectory(conversation, signal);
    if (row.targets.some((target) => !current.some((device) => sameDevice(device, target))))
      throw new Error('A device in this pending message is no longer verified. Retry is blocked.');
    for (const target of row.targets) {
      const actual = await actualDevice(conversation.peer.id, target);
      actual.free?.();
    }
    await checkIdentity(auth);
    signal.throwIfAborted();
    const createdAt = await transport.send({
      ...requestFields(conversation, signal),
      deviceId: identity.deviceId,
      messageId: row.messageId,
      targets: row.targets,
    });
    // Persist even during lock: the server may have accepted the message.
    row.createdAt = createdAt;
    row.status = 'sent';
    delete row.targets;
    await history.write(conversation.id, rows);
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
  async function decryptIncoming(conversation, message, device) {
    const content = parseCiphertext(
      message.target.ciphertext,
      device.agreementKey,
      identity.keys.curve25519,
    );
    await verifyEnvelope(
      device.signingKey,
      message.target.signature,
      envelopeSignatureMessage(message),
    );
    const actual = await actualDevice(conversation.peer.id, device);
    actual.free?.();
    // SDK validates Olm sender, recipient and signing key. The application also checks the pinned device and encrypted message scope.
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
          throw new Error('The decrypted message sender is not verified.');
      } finally {
        info.free?.();
      }
      const event = JSON.parse(events[0].rawEvent);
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
        throw new Error('Encrypted message scope did not match.');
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
    async cached(conversation) {
      assertConversation(conversation, identity);
      return visibleRows(await history.read(conversation.id));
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
        const messageId = crypto.randomUUID();
        const targets = [];
        for (const device of devices) {
          await prepareDevice({ conversation, device, signal });
          signal.throwIfAborted();
          const actual = await actualDevice(conversation.peer.id, device);
          try {
            const content = {
              conversationId: conversation.id,
              messageId,
              senderAccountId: identity.accountId,
              senderDeviceId: identity.deviceId,
              recipientAccountId: conversation.peer.id,
              recipientDeviceId: device.deviceId,
              text,
            };
            const ciphertext = await actual.encryptToDeviceEvent(MESSAGE_TYPE, content);
            parseCiphertext(ciphertext, identity.keys.curve25519, device.agreementKey);
            const target = {
              deviceId: device.deviceId,
              signingKey: device.signingKey,
              agreementKey: device.agreementKey,
              ciphertext,
            };
            target.signature = await sign(
              envelopeSignatureMessage({
                conversationId: conversation.id,
                senderAccountId: identity.accountId,
                senderDeviceId: identity.deviceId,
                recipientAccountId: conversation.peer.id,
                messageId,
                target,
              }),
            );
            targets.push(target);
          } finally {
            actual.free?.();
          }
        }
        const row = {
          id: identity.deviceId + ':' + messageId,
          messageId,
          direction: 'out',
          text,
          createdAt: new Date().toISOString(),
          status: 'pending',
          targets,
        };
        rows.push(row);
        // Durable encrypted outbox before any network write; retries reuse exact signed ciphertext.
        await history.write(conversation.id, rows);
        await postPending(conversation, rows, row, signal);
        return visibleRows(rows);
      }, externalSignal);
    },
    retry({ conversation, signal: externalSignal }) {
      return run(async (signal) => {
        assertConversation(conversation, identity);
        const rows = await history.read(conversation.id);
        const row = rows.find((x) => x.status === 'pending');
        if (row) await postPending(conversation, rows, row, signal);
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
        const rows = await history.read(conversation.id);
        const devices = await verifiedDirectory(conversation, signal);
        if (!devices.length) return { rows: visibleRows(rows), verified: 0, warning: '' };
        const fields = await signInbox(conversation, 'read', devices.map((x) => x.deviceId).sort());
        signal.throwIfAborted();
        const messages = await transport.inbox({ ...requestFields(conversation, signal), fields });
        const ack = [];
        let warning = '';
        for (const message of messages) {
          signal.throwIfAborted();
          const device = knownEnvelope(conversation, message, devices);
          const id = message.senderDeviceId + ':' + message.messageId;
          // Authenticate every delivery, including redelivery, before acknowledging it.
          await verifyEnvelope(
            device.signingKey,
            message.target.signature,
            envelopeSignatureMessage(message),
          );
          let row = rows.find((x) => x.id === id && x.direction === 'in');
          if (row && row.signature !== message.target.signature)
            throw new Error('Conflicting message identifier. Delivery blocked.');
          if (row?.status === 'received') {
            ack.push(message.id);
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
            };
            rows.push(row);
            // Journal before the non-transactional SDK decryption step.
            await history.write(conversation.id, rows);
          }
          let text;
          try {
            text = await decryptIncoming(conversation, message, device);
          } catch {
            row.status = 'failed';
            await history.write(conversation.id, rows);
            warning =
              'Some encrypted messages could not be decrypted. Their ciphertext remains on the server.';
            continue;
          }
          row.text = text;
          row.status = 'received';
          // Always finish the durable history write after consuming ciphertext, even if locking.
          await history.write(conversation.id, rows);
          ack.push(message.id);
        }
        signal.throwIfAborted();
        if (ack.length) {
          const fields = await signInbox(conversation, 'ack', ack);
          await transport.ack({ ...requestFields(conversation, signal), fields });
        }
        return { rows: visibleRows(rows), verified: devices.length, warning };
      }, externalSignal);
    },
  };
}
