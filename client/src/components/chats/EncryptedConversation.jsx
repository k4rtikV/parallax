import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { messageDayGroups } from '../../utils/chatDates.js';
import { MESSAGE_MAX_CHARS, validText } from '@parallax/shared';
import { waitForCryptoIdle } from '../../crypto/backgroundInbox.js';
import { unreadCount, unreadIds } from '../../crypto/unreadHistory.js';
import { inboxDelay, inboxWakeDelay, FALLBACK_POLL_MS } from '../../crypto/inboxSchedule.js';
import {
  deliveryDelay,
  MAX_AUTO_RETRIES,
  transientDeliveryError,
} from '../../crypto/deliveryRetry.js';

export default function EncryptedConversation({
  conversation,
  lease,
  channel,
  onUnread,
  onSessionInvalidated,
  onAuthorizationChanged,
  onSecurity,
}) {
  const [rows, setRows] = useState([]);
  const [calendarNow, setCalendarNow] = useState(() => new Date());
  const dayGroups = useMemo(() => messageDayGroups(rows, calendarNow), [rows, calendarNow]);
  useEffect(() => {
    const update = () => setCalendarNow(new Date());
    const timer = setInterval(update, 60000);
    document.addEventListener('visibilitychange', update);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', update);
    };
  }, []);
  const [verified, setVerified] = useState(0);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(true);
  const [online, setOnline] = useState(() => navigator.onLine !== false);
  const [live, setLive] = useState(() => channel.live());
  const [error, setError] = useState('');
  const [syncError, setSyncError] = useState('');
  const [warning, setWarning] = useState('');
  const lifecycle = useRef(null);
  const inFlight = useRef(false);
  const wakeRef = useRef(null);
  const displayedRef = useRef([]);
  const invalidated = useRef(onSessionInvalidated);
  const timeline = useRef(null);
  useEffect(() => {
    invalidated.current = onSessionInvalidated;
  }, [onSessionInvalidated]);
  function handleError(error) {
    if (
      error.code === 'CRYPTO_DEVICE_UNAUTHORIZED' ||
      (lease.maintenance?.enforced && error.code === 'CRYPTO_DEVICE_NOT_FOUND')
    )
      onAuthorizationChanged?.();
    if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
      invalidated.current?.();
    setError(error.message || 'Encrypted delivery is unavailable.');
  }
  useEffect(() => {
    const controller = new AbortController();
    lifecycle.current = controller;
    let timer;
    let syncFailures = 0;
    let liveConnected = channel.live();
    let wakeRequested = false;
    let blockedUntil = 0;
    let lastStarted = 0;
    let scheduledAt = Infinity;

    function schedule(delay) {
      clearTimeout(timer);
      scheduledAt = Infinity;
      if (!controller.signal.aborted && navigator.onLine !== false) {
        const wait = Math.max(delay, inboxWakeDelay({ lastStarted, blockedUntil }));
        scheduledAt = Date.now() + wait;
        timer = setTimeout(poll, wait);
      }
    }
    function wake() {
      if (controller.signal.aborted || navigator.onLine === false) return;
      wakeRequested = true;
      if (inFlight.current) return;
      const delay = inboxWakeDelay({ lastStarted, blockedUntil });
      if (Date.now() + delay < scheduledAt) schedule(delay);
    }
    wakeRef.current = wake;
    const unsubscribe = channel.subscribe((connected) => {
      liveConnected = connected;
      setLive(connected);
      wake();
    });
    function connectionChanged() {
      const connected = navigator.onLine !== false;
      setOnline(connected);
      clearTimeout(timer);
      scheduledAt = Infinity;
      if (connected) schedule(0);
    }
    function visibilityChanged() {
      if (document.visibilityState === 'visible') {
        // Rows must have been rendered before becoming eligible to mark read.
        wake();
      } else {
        displayedRef.current = [];
      }
    }
    async function poll() {
      scheduledAt = Infinity;
      if (controller.signal.aborted) return;
      if (inFlight.current || lease.messages.busy()) {
        schedule(FALLBACK_POLL_MS);
        return;
      }
      inFlight.current = true;
      const releaseForeground = channel.hold();
      wakeRequested = false;
      lastStarted = Date.now();
      setSyncing(true);
      let nextDelay = FALLBACK_POLL_MS;
      let latestRows = [];
      try {
        let cached = await lease.messages.cached(conversation);
        if (controller.signal.aborted) return;
        setRows(cached);
        onUnread(conversation.id, unreadCount(cached));
        if (navigator.onLine === false) return;
        if (document.visibilityState === 'visible' && displayedRef.current.length) {
          const displayedIds = displayedRef.current;
          displayedRef.current = [];
          cached = await lease.messages.markRead({
            conversation,
            displayedIds,
            signal: controller.signal,
          });
          if (controller.signal.aborted) return;
          setRows(cached);
          onUnread(conversation.id, unreadCount(cached));
        }
        const result = await lease.messages.sync({ conversation, signal: controller.signal });
        if (controller.signal.aborted) return;
        latestRows = result.rows;
        setRows(result.rows);
        onUnread(conversation.id, unreadCount(result.rows));
        setVerified(result.verified);
        setWarning(result.warning);
        setSyncError('');
        syncFailures = 0;
        const pending = result.rows.find((row) => row.status === 'pending');
        if (
          pending &&
          Number.isSafeInteger(pending.retryAt) &&
          pending.retryAt <= Date.now() &&
          navigator.onLine !== false
        ) {
          try {
            const recovered = await lease.messages.retry({
              conversation,
              signal: controller.signal,
              automatic: true,
              expectedMessageId: pending.messageId,
            });
            if (controller.signal.aborted) return;
            latestRows = recovered;
            setRows(recovered);
            if (!recovered.some((row) => row.status === 'pending')) setError('');
          } catch (error) {
            if (controller.signal.aborted) return;
            if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
              invalidated.current?.();
            if (
              error.code === 'CRYPTO_DEVICE_UNAUTHORIZED' ||
              (lease.maintenance?.enforced && error.code === 'CRYPTO_DEVICE_NOT_FOUND')
            )
              onAuthorizationChanged?.();
            setError(error.message || 'Unable to retry encrypted delivery.');
            // A transient failure before the durable retry claim must not cause
            // repeated identity/network checks at the normal polling interval.
            if (transientDeliveryError(error)) {
              nextDelay = deliveryDelay(error, pending.autoAttempts ?? 0);
              blockedUntil = Date.now() + nextDelay;
            }
            const latest = await lease.messages.cached(conversation);
            if (controller.signal.aborted) return;
            latestRows = latest;
            setRows(latest);
          }
        }
        nextDelay = inboxDelay({ live: liveConnected && !result.more, rows: latestRows });
      } catch (error) {
        if (!controller.signal.aborted) {
          setVerified(0);
          if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
            invalidated.current?.();
          if (
            error.code === 'CRYPTO_DEVICE_UNAUTHORIZED' ||
            (lease.maintenance?.enforced && error.code === 'CRYPTO_DEVICE_NOT_FOUND')
          )
            onAuthorizationChanged?.();
          setSyncError(error.message || 'Unable to check encrypted messages.');
          nextDelay = transientDeliveryError(error) ? deliveryDelay(error, syncFailures) : 15000;
          blockedUntil = Date.now() + nextDelay;
          syncFailures = Math.min(syncFailures + 1, 2);
        }
      } finally {
        releaseForeground();
        inFlight.current = false;
        if (!controller.signal.aborted) {
          setSyncing(false);
          schedule(wakeRequested ? 0 : nextDelay);
        }
      }
    }
    window.addEventListener('online', connectionChanged);
    window.addEventListener('offline', connectionChanged);
    document.addEventListener('visibilitychange', visibilityChanged);
    clearTimeout(timer);
    void poll();
    return () => {
      controller.abort();
      unsubscribe();
      if (wakeRef.current === wake) wakeRef.current = null;
      clearTimeout(timer);
      window.removeEventListener('online', connectionChanged);
      window.removeEventListener('offline', connectionChanged);
      document.removeEventListener('visibilitychange', visibilityChanged);
      if (lifecycle.current === controller) lifecycle.current = null;
    };
  }, [lease, conversation, channel, onUnread, onAuthorizationChanged]);
  useEffect(() => {
    function displayed() {
      displayedRef.current = document.visibilityState === 'visible' ? unreadIds(rows) : [];
      if (displayedRef.current.length) wakeRef.current?.();
    }
    displayed();
    document.addEventListener('visibilitychange', displayed);
    return () => document.removeEventListener('visibilitychange', displayed);
  }, [rows]);
  useEffect(() => {
    if (timeline.current) timeline.current.scrollTop = timeline.current.scrollHeight;
  }, [rows.length]);
  const pendingRow = rows.find((row) => row.status === 'pending');
  const pending = Boolean(pendingRow);

  async function submit(action) {
    const controller = lifecycle.current;
    if (
      !controller ||
      controller.signal.aborted ||
      inFlight.current ||
      (action !== 'discardPending' && (!verified || !online || navigator.onLine === false)) ||
      (action === 'send' && (!validText(draft) || pending))
    )
      return;
    if (
      action === 'discardPending' &&
      !window.confirm(
        'Discard the local pending copy? The message may already have reached the recipient if a server response was lost.',
      )
    )
      return;
    inFlight.current = true;
    setBusy(true);
    const releaseForeground = channel.hold();
    setError('');
    try {
      await waitForCryptoIdle(lease.messages, controller.signal);
      const result = await lease.messages[action]({
        conversation,
        text: draft,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      setRows(result);
      if (action === 'send') setDraft('');
    } catch (error) {
      if (!controller.signal.aborted) {
        handleError(error);
        try {
          const cached = await lease.messages.cached(conversation);
          if (!controller.signal.aborted) {
            setRows(cached);
            if (action === 'send' && cached.some((row) => row.status === 'pending')) setDraft('');
          }
        } catch {
          /* Preserve the current draft and display the original error. */
        }
      }
    } finally {
      releaseForeground();
      inFlight.current = false;
      channel.notifyOutbox();
      if (!controller.signal.aborted) {
        setBusy(false);
        wakeRef.current?.();
      }
    }
  }

  return (
    <section className="encrypted-conversation" aria-label="Encrypted messages">
      <div className="encrypted-conversation__status">
        <span>
          {!online
            ? 'Offline · local history only'
            : verified
              ? 'End-to-end encrypted · ' +
                verified +
                ' verified ' +
                (verified === 1 ? 'device' : 'devices') +
                (live ? ' · Live' : ' · Polling')
              : syncing
                ? 'Checking verified devices…'
                : syncError
                  ? 'Unable to check encryption'
                  : 'No verified recipient device'}
        </span>
        <button type="button" className="direct-conversation-action" onClick={onSecurity}>
          Security
        </button>
      </div>
      <div
        className="encrypted-conversation__timeline"
        ref={timeline}
        aria-label="Message history"
        role="log"
      >
        {rows.length === 0 && (
          <p className="encrypted-conversation__empty">
            {!online
              ? 'No local messages. Reconnect to check for new messages.'
              : verified
                ? 'No messages yet. Start the conversation.'
                : 'Verify your contact’s device to start messaging.'}
          </p>
        )}
        {dayGroups.map((group) => (
          <Fragment key={group.key ?? 'unknown-date'}>
            <div className="encrypted-conversation__day" role="separator" aria-label={group.label}>
              {group.key ? (
                <time dateTime={group.key}>{group.label}</time>
              ) : (
                <span>{group.label}</span>
              )}
            </div>
            {group.rows.map((row) => (
              <div className={'encrypted-message encrypted-message--' + row.direction} key={row.id}>
                <div className="encrypted-message__bubble">
                  <p>
                    {row.status === 'failed' || row.status === 'receiving'
                      ? 'Encrypted message unavailable'
                      : row.text}
                  </p>
                  <span>
                    {Number.isFinite(Date.parse(row.createdAt))
                      ? new Date(row.createdAt).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })
                      : 'Time unavailable'}
                    {row.status === 'pending'
                      ? ' · Pending'
                      : row.status === 'sent'
                        ? ' · Sent'
                        : row.status === 'failed'
                          ? ' · Unable to decrypt'
                          : ''}
                  </span>
                </div>
              </div>
            ))}
          </Fragment>
        ))}
      </div>
      {(error || syncError || warning) && (
        <p className="encrypted-conversation__error" role="alert">
          {error || syncError || warning}
        </p>
      )}
      {pending && (
        <div className="encrypted-conversation__pending">
          <span role="status">
            {!online
              ? 'Pending message saved. Waiting for connection.'
              : Number.isSafeInteger(pendingRow.retryAt)
                ? 'Pending message saved. Automatic retry scheduled.'
                : pendingRow.autoAttempts >= MAX_AUTO_RETRIES
                  ? 'Automatic retry limit reached. Retry manually or discard.'
                  : 'Pending message saved. Retry manually or discard.'}
          </span>
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy || syncing || !verified || !online}
            onClick={() => void submit('retry')}
          >
            Retry
          </button>
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy || syncing}
            onClick={() => void submit('discardPending')}
          >
            Discard local copy
          </button>
        </div>
      )}
      <form
        className="encrypted-conversation__composer"
        onSubmit={(event) => {
          event.preventDefault();
          void submit('send');
        }}
      >
        <textarea
          aria-label="Message"
          placeholder="Write a message…"
          rows={2}
          value={draft}
          maxLength={MESSAGE_MAX_CHARS * 2}
          onChange={(event) => setDraft(event.target.value)}
          disabled={!online || !verified || pending || busy}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
              event.preventDefault();
              void submit('send');
            }
          }}
        />
        <button
          className="encrypted-conversation__send"
          type="submit"
          disabled={!online || !verified || pending || busy || syncing || !validText(draft)}
        >
          Send
        </button>
      </form>
    </section>
  );
}
