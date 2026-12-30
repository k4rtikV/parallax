import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';

import { getPeerDevices, listConversations, openConversation } from '../../api/conversationApi.js';
import AuthenticatedDiscovery from './AuthenticatedDiscovery.jsx';
import CryptoStorePanel from '../crypto/CryptoStorePanel.jsx';
import EncryptedConversation from './EncryptedConversation.jsx';
import { messagingAccess } from '../../crypto/accountDeviceTrust.js';
import { openInboxEvents } from '../../crypto/inboxEvents.js';
import { createInboxSignal, startBackgroundInbox } from '../../crypto/backgroundInbox.js';
import { startBackgroundOutbox } from '../../crypto/backgroundOutbox.js';

import './AuthenticatedChatWorkspace.css';

function handleAuthError(error, onSessionInvalidated) {
  if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code)) {
    onSessionInvalidated?.();
  }
}

function Avatar({ username }) {
  return (
    <span className="conversation-avatar" aria-hidden="true">
      {username?.slice(1, 2).toUpperCase() || '?'}
    </span>
  );
}

const EMPTY_NOTIFICATIONS = Object.freeze({
  counts: {},
  conversations: {},
  error: '',
  outboxError: '',
});

function ConversationDirectory({
  account,
  sessionId,
  selectedId,
  onSelect,
  onSessionInvalidated,
  lease,
  notifications,
  onUnread,
}) {
  const [conversations, setConversations] = useState([]);
  const [cursor, setCursor] = useState(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const listRequest = useRef(null);
  const current = useRef(true);
  const invalidatedRef = useRef(onSessionInvalidated);

  useLayoutEffect(() => {
    invalidatedRef.current = onSessionInvalidated;
  }, [onSessionInvalidated]);

  const load = useCallback(
    async (after = null, keep = null) => {
      listRequest.current?.abort();
      const controller = new AbortController();
      listRequest.current = controller;
      setBusy(true);
      setError('');
      try {
        const page = await listConversations({
          accountId: account.id,
          sessionId,
          after,
          signal: controller.signal,
        });
        if (controller.signal.aborted || listRequest.current !== controller) return;
        setConversations((previous) => {
          const byId = new Map((after ? previous : []).map((item) => [item.id, item]));
          if (keep) byId.set(keep.id, keep);
          for (const item of page.conversations) byId.set(item.id, item);
          return Array.from(byId.values()).sort((a, b) => a.id.localeCompare(b.id));
        });
        setCursor(page.nextCursor);
      } catch (requestError) {
        if (controller.signal.aborted || listRequest.current !== controller) return;
        setError(requestError.message);
        handleAuthError(requestError, invalidatedRef.current);
      } finally {
        if (listRequest.current === controller && !controller.signal.aborted) {
          listRequest.current = null;
          setBusy(false);
        }
      }
    },
    [account.id, sessionId],
  );

  useEffect(() => {
    current.current = true;
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) void load();
    });
    return () => {
      cancelled = true;
      current.current = false;
      listRequest.current?.abort();
      listRequest.current = null;
    };
  }, [load]);

  const visibleConversations = useMemo(() => {
    const byId = new Map(Object.values(notifications.conversations).map((item) => [item.id, item]));
    for (const item of conversations) byId.set(item.id, item);
    return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
  }, [conversations, notifications.conversations]);

  useEffect(() => {
    if (!lease?.messages) return;
    let cancelled = false;
    async function restoreUnread() {
      for (const conversation of conversations) {
        if (cancelled) return;
        if (!conversation.peer.username) continue;
        try {
          const count = await lease.messages.unreadCount(conversation);
          if (!cancelled) onUnread(conversation.id, count, true);
        } catch {
          // The background or foreground sync reports inaccessible history.
        }
      }
    }
    void restoreUnread();
    return () => {
      cancelled = true;
    };
  }, [conversations, lease, onUnread]);

  async function open(user, signal) {
    const conversation = await openConversation({
      accountId: account.id,
      sessionId,
      peerId: user.id,
      signal,
    });
    if (signal.aborted || !current.current) return;
    listRequest.current?.abort();
    listRequest.current = null;
    setBusy(false);
    setConversations((previous) => {
      const byId = new Map(previous.map((item) => [item.id, item]));
      byId.set(conversation.id, conversation);
      return Array.from(byId.values()).sort((a, b) => a.id.localeCompare(b.id));
    });
    onSelect(conversation);
    void load(null, conversation);
  }

  return (
    <>
      <AuthenticatedDiscovery
        account={account}
        sessionId={sessionId}
        onOpen={open}
        onSessionInvalidated={onSessionInvalidated}
      />
      <div className="direct-conversation-tools">
        <button
          className="direct-conversation-action"
          type="button"
          disabled={busy}
          onClick={() => void load()}
        >
          Refresh list
        </button>
      </div>
      <div className="conversation-list direct-conversation-list" aria-busy={busy}>
        {error && (
          <p className="direct-conversation-status" role="alert">
            {error}
          </p>
        )}
        {!!notifications.error && (
          <p className="direct-conversation-status" role="status">
            {notifications.error}
          </p>
        )}
        {!!notifications.outboxError && (
          <p className="direct-conversation-status" role="status">
            {notifications.outboxError}
          </p>
        )}
        {!error && visibleConversations.length === 0 && (
          <div className="conversation-list__empty" role="status">
            <strong>{busy ? 'Loading conversations…' : 'No conversations yet'}</strong>
            {!busy && <p>Find a user by their exact username to begin.</p>}
          </div>
        )}
        {visibleConversations.map((conversation) => (
          <button
            key={conversation.id}
            type="button"
            className={['conversation-item', selectedId === conversation.id ? 'is-selected' : '']
              .filter(Boolean)
              .join(' ')}
            aria-current={selectedId === conversation.id ? 'true' : undefined}
            disabled={!conversation.peer.username}
            onClick={() => onSelect(conversation)}
          >
            <Avatar username={conversation.peer.username} />
            <span className="conversation-item__content">
              <span className="conversation-item__name">
                {conversation.peer.username ?? 'Unavailable account'}
              </span>
              <span className="conversation-item__preview">
                {conversation.peer.username ? 'Encrypted conversation' : 'Account unavailable'}
              </span>
            </span>
            {lease && notifications.counts[conversation.id] > 0 && (
              <span className="conversation-item__meta">
                <span
                  className="conversation-item__unread"
                  aria-label={notifications.counts[conversation.id] + ' unread messages'}
                >
                  {notifications.counts[conversation.id]}
                </span>
              </span>
            )}
          </button>
        ))}
        {cursor && (
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy}
            onClick={() => void load(cursor)}
          >
            Load more
          </button>
        )}
      </div>
    </>
  );
}

function PeerDeviceRow({ device, lease, conversation, busy, run, result }) {
  const [fingerprint, setFingerprint] = useState('');
  const trust = lease?.peers?.status(conversation.peer.id, device) ?? 'locked';
  return (
    <li>
      <strong>
        {trust === 'verified'
          ? 'Fingerprint verified on this device'
          : trust === 'changed'
            ? 'Keys changed — blocked'
            : 'Unverified device'}
      </strong>
      <code>{device.deviceId}</code>
      <details>
        <summary>Public signing key</summary>
        <code>{device.signingKey}</code>
      </details>
      {trust === 'unverified' && (
        <form
          className="peer-verify-form"
          onSubmit={(event) => {
            event.preventDefault();
            run('verify', device, fingerprint);
            setFingerprint('');
          }}
        >
          <label htmlFor={'fingerprint-' + device.deviceId}>
            Fingerprint received directly from this device
          </label>
          <input
            id={'fingerprint-' + device.deviceId}
            value={fingerprint}
            onChange={(event) => setFingerprint(event.target.value)}
            placeholder="Paste the full fingerprint"
            autoComplete="off"
            spellCheck={false}
            maxLength={95}
            disabled={busy}
          />
          <button
            className="direct-conversation-action"
            type="submit"
            disabled={busy || !fingerprint.trim()}
          >
            Verify fingerprint
          </button>
        </form>
      )}
      {trust === 'verified' && (
        <div className="peer-verify-actions">
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy}
            onClick={() => run('prepare', device)}
          >
            Prepare encrypted session
          </button>
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy}
            onClick={() => run('forget', device)}
          >
            Forget verification
          </button>
        </div>
      )}
      {trust === 'changed' && (
        <span role="alert">
          Do not accept changed keys. Ask your contact to register a replacement device.
        </span>
      )}
      {result?.deviceId === device.deviceId && (
        <span
          role={result.error ? 'alert' : 'status'}
          className={result.error ? 'peer-verify-error' : 'peer-verify-success'}
        >
          {result.text}
        </span>
      )}
    </li>
  );
}

function PeerDevices({ account, sessionId, conversation, lease, onSessionInvalidated }) {
  const [devices, setDevices] = useState([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const [operation, setOperation] = useState(false);
  const [result, setResult] = useState(null);
  const opRef = useRef(null);
  const invalidatedRef = useRef(onSessionInvalidated);

  useLayoutEffect(() => {
    invalidatedRef.current = onSessionInvalidated;
  }, [onSessionInvalidated]);

  useEffect(() => {
    const controller = new AbortController();
    getPeerDevices({
      accountId: account.id,
      sessionId,
      conversationId: conversation.id,
      peerId: conversation.peer.id,
      signal: controller.signal,
    })
      .then((result) => {
        if (controller.signal.aborted) return;
        setDevices(result);
        setBusy(false);
      })
      .catch((requestError) => {
        if (controller.signal.aborted) return;
        setDevices([]);
        setError(requestError.message);
        setBusy(false);
        handleAuthError(requestError, invalidatedRef.current);
      });
    return () => controller.abort();
  }, [account.id, sessionId, conversation.id, conversation.peer.id, revision]);

  useEffect(
    () => () => {
      opRef.current?.abort();
      opRef.current = null;
    },
    [lease],
  );

  function refresh() {
    setDevices([]);
    setError('');
    setResult(null);
    setBusy(true);
    setRevision((value) => value + 1);
  }

  async function run(action, device, fingerprint) {
    if (!lease?.peers || opRef.current || busy) return;
    const controller = new AbortController();
    opRef.current = controller;
    setOperation(true);
    setResult(null);
    try {
      await lease.peers[action]({ conversation, device, fingerprint, signal: controller.signal });
      if (controller.signal.aborted) return;
      setResult({
        deviceId: device.deviceId,
        text:
          action === 'prepare'
            ? 'Outbound Olm session prepared.'
            : action === 'verify'
              ? 'Fingerprint verified.'
              : 'Verification removed.',
      });
    } catch (requestError) {
      if (controller.signal.aborted) return;
      setResult({ deviceId: device.deviceId, text: requestError.message, error: true });
      handleAuthError(requestError, invalidatedRef.current);
    } finally {
      if (opRef.current === controller) {
        opRef.current = null;
        setOperation(false);
      }
    }
  }

  const verified = lease?.peers
    ? devices.filter((device) => lease.peers.status(conversation.peer.id, device) === 'verified')
        .length
    : 0;
  return (
    <section
      className="direct-conversation-devices"
      aria-label="Peer device directory"
      aria-busy={busy || operation}
    >
      <div className="direct-conversation-device-heading">
        <h3>Registered peer devices</h3>
        <button
          className="direct-conversation-action"
          type="button"
          onClick={refresh}
          disabled={busy || operation}
        >
          Refresh devices
        </button>
      </div>
      {busy ? (
        <p role="status">Loading registered devices…</p>
      ) : error ? (
        <p role="alert">{error}</p>
      ) : devices.length === 0 ? (
        <p role="status">
          This user has no registered encryption devices. Ask them to initialize encryption.
        </p>
      ) : (
        <>
          <p role="status">
            {devices.length} registered {devices.length === 1 ? 'device' : 'devices'} ·{' '}
            {verified ? verified + ' verified here' : 'Unverified'}
          </p>
          <details
            className="direct-conversation-device-details"
            key={lease ? 'unlocked' : 'locked'}
          >
            <summary>{lease ? 'Verify peer devices' : 'View public device details'}</summary>
            {lease && (
              <p>
                Ask your contact for their device fingerprint in person or through a separate
                trusted channel. Verify each device separately.
              </p>
            )}
            <ul>
              {devices.map((device) => (
                <PeerDeviceRow
                  key={device.deviceId}
                  device={device}
                  lease={lease}
                  conversation={conversation}
                  busy={operation}
                  run={run}
                  result={result}
                />
              ))}
            </ul>
          </details>
        </>
      )}
      <p>
        {lease
          ? 'Message delivery is restricted to devices you have verified.'
          : 'Unlock encryption to verify devices and prepare encrypted sessions.'}
      </p>
    </section>
  );
}

function AuthenticatedChatWorkspace({
  active,
  account,
  sessionId,
  sessionRevision,
  sessionBusy,
  lease,
  onEncryptionLeaseChange,
  deviceTrust,
  onSessionInvalidated,
}) {
  const [selection, setSelection] = useState(null);
  const [showSecurity, setShowSecurity] = useState(false);
  const scope = `${account.id}:${sessionId}:${sessionRevision}`;
  const selected = selection?.scope === scope ? selection.conversation : null;
  const access = messagingAccess(lease, deviceTrust);
  const deliveryLease = access.allowed ? lease : null;
  const enforced = access.enforced;
  const refreshAuthorization = deviceTrust?.refresh;
  const showChat = !!(
    active &&
    selected?.peer.username &&
    deliveryLease?.messages &&
    !showSecurity
  );
  const channel = useMemo(() => createInboxSignal(), [lease]);
  const latestLease = useRef(null);
  const foreground = useRef({ activeId: null, paused: false });
  const invalidated = useRef(onSessionInvalidated);
  const [notificationState, setNotificationState] = useState(null);
  const notifications =
    deliveryLease && notificationState?.lease === deliveryLease
      ? notificationState
      : EMPTY_NOTIFICATIONS;

  useLayoutEffect(() => {
    latestLease.current = deliveryLease;
    foreground.current = {
      activeId: showChat ? selected.id : null,
      paused: Boolean(active && selected && showSecurity),
    };
    invalidated.current = onSessionInvalidated;
    channel.notifyOutbox();
  }, [deliveryLease, active, selected, showChat, showSecurity, onSessionInvalidated, channel]);

  const onUnread = useCallback(
    (id, count, restoreOnly = false) => {
      if (!lease || latestLease.current !== lease) return;
      setNotificationState((previous) => {
        const state = previous?.lease === lease ? previous : { ...EMPTY_NOTIFICATIONS, lease };
        if (Object.hasOwn(state.counts, id) && (restoreOnly || state.counts[id] === count))
          return state;
        return { ...state, counts: { ...state.counts, [id]: count } };
      });
    },
    [lease],
  );

  useEffect(() => {
    if (!deliveryLease?.messages) return;
    let stopped = false;
    let stopEvents;
    const getForeground = () =>
      latestLease.current === deliveryLease ? foreground.current : { activeId: null, paused: true };
    function update(mutator) {
      if (stopped || latestLease.current !== deliveryLease) return;
      setNotificationState((previous) => {
        const state =
          previous?.lease === deliveryLease
            ? previous
            : { ...EMPTY_NOTIFICATIONS, lease: deliveryLease };
        return mutator(state);
      });
    }
    const background = startBackgroundInbox({
      messages: deliveryLease.messages,
      channel,
      getForeground,
      onFound: (page) =>
        update((state) => {
          const conversations = { ...state.conversations };
          let changed = false;
          for (const item of page) {
            const old = conversations[item.id];
            if (!old || old.peer.username !== item.peer.username) {
              conversations[item.id] = item;
              changed = true;
            }
          }
          return changed ? { ...state, conversations } : state;
        }),
      onUnread,
      onError: (error) => {
        if (stopped) return;
        if (error) {
          handleAuthError(error, invalidated.current);
          if (
            error.code === 'CRYPTO_DEVICE_UNAUTHORIZED' ||
            (enforced && error.code === 'CRYPTO_DEVICE_NOT_FOUND')
          )
            refreshAuthorization?.();
        }
        const message = error ? 'Background synchronization will retry.' : '';
        update((state) => (state.error === message ? state : { ...state, error: message }));
      },
    });
    const outbox = startBackgroundOutbox({
      messages: deliveryLease.messages,
      channel,
      getForeground,
      onScanError: (unavailable) => {
        const message = unavailable ? 'Some local pending messages could not be checked.' : '';
        update((state) =>
          state.outboxError === message ? state : { ...state, outboxError: message },
        );
      },
      onError: (error) => {
        if (!stopped && latestLease.current === deliveryLease) {
          handleAuthError(error, invalidated.current);
          if (
            error.code === 'CRYPTO_DEVICE_UNAUTHORIZED' ||
            (enforced && error.code === 'CRYPTO_DEVICE_NOT_FOUND')
          )
            refreshAuthorization?.();
        }
        // Pending delivery status remains in its encrypted conversation; never
        // expose message content or recipient information in a global error.
      },
    });
    function connect() {
      stopEvents?.();
      channel.notify(false);
      if (navigator.onLine === false) return;
      stopEvents = openInboxEvents({
        sessionId,
        ...(enforced ? { getProof: deliveryLease.messages.eventProof } : {}),
        onReady: () => channel.notify(true),
        onInbox: () => channel.notify(),
        onUnavailable: () => channel.notify(false),
      });
      background.wake();
      outbox.wake();
    }
    window.addEventListener('online', connect);
    window.addEventListener('offline', connect);
    connect();
    return () => {
      stopped = true;
      stopEvents?.();
      background.stop();
      outbox.stop();
      window.removeEventListener('online', connect);
      window.removeEventListener('offline', connect);
    };
  }, [deliveryLease, enforced, sessionId, channel, onUnread, refreshAuthorization]);

  const onLeaseChange = useCallback(
    (lease) => {
      if (!lease) setNotificationState(null);
      onEncryptionLeaseChange(lease);
    },
    [onEncryptionLeaseChange],
  );

  return (
    <div className="chat-workspace crypto-chat-workspace">
      <aside className="conversation-pane" aria-label="Conversations">
        {active && !sessionBusy && (
          <ConversationDirectory
            key={scope}
            account={account}
            sessionId={sessionId}
            selectedId={selected?.id}
            lease={deliveryLease}
            notifications={notifications}
            onUnread={onUnread}
            onSelect={(conversation) => {
              setSelection({ scope, conversation });
              setShowSecurity(false);
            }}
            onSessionInvalidated={onSessionInvalidated}
          />
        )}
      </aside>

      <section className="message-workspace" aria-label="Encryption workspace">
        {active && !sessionBusy && selected && (
          <>
            <header className="message-workspace__header">
              <Avatar username={selected.peer.username} />
              <div className="message-workspace__identity">
                <h2>{selected.peer.username ?? 'Unavailable account'}</h2>
                <span>Direct conversation</span>
              </div>
            </header>
            {!showChat && (!lease || deliveryLease) && (
              <PeerDevices
                key={scope + ':' + selected.id + ':' + (lease ? 'unlocked' : 'locked')}
                account={account}
                sessionId={sessionId}
                conversation={selected}
                lease={deliveryLease}
                onSessionInvalidated={onSessionInvalidated}
              />
            )}
            {!showChat && deliveryLease?.messages && (
              <button
                type="button"
                className="direct-conversation-action back-to-encrypted-chat"
                onClick={() => setShowSecurity(false)}
              >
                Back to chat
              </button>
            )}
          </>
        )}
        {showChat && (
          <EncryptedConversation
            key={scope + ':' + selected.id}
            conversation={selected}
            lease={deliveryLease}
            channel={channel}
            onAuthorizationChanged={refreshAuthorization}
            onUnread={onUnread}
            onSessionInvalidated={onSessionInvalidated}
            onSecurity={() => setShowSecurity(true)}
          />
        )}
        <div className="crypto-store-container" hidden={showChat}>
          <CryptoStorePanel
            key={scope}
            onLeaseChange={onLeaseChange}
            deviceTrust={deviceTrust}
            account={account}
            sessionId={sessionId}
            sessionRevision={sessionRevision}
            disabled={sessionBusy}
            onSessionInvalidated={onSessionInvalidated}
          />
        </div>
      </section>
    </div>
  );
}

export default AuthenticatedChatWorkspace;
