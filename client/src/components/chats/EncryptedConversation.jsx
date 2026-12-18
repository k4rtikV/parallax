import { useEffect, useRef, useState } from 'react';
import { MESSAGE_MAX_CHARS, validText } from '@parallax/shared';

export default function EncryptedConversation({
  conversation,
  lease,
  onSessionInvalidated,
  onSecurity,
}) {
  const [rows, setRows] = useState([]);
  const [verified, setVerified] = useState(0);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(true);
  const [error, setError] = useState('');
  const [syncError, setSyncError] = useState('');
  const [warning, setWarning] = useState('');
  const lifecycle = useRef(null);
  const inFlight = useRef(false);
  const invalidated = useRef(onSessionInvalidated);
  const timeline = useRef(null);
  useEffect(() => {
    invalidated.current = onSessionInvalidated;
  }, [onSessionInvalidated]);
  function handleError(error) {
    if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
      invalidated.current?.();
    setError(error.message || 'Encrypted delivery is unavailable.');
  }
  useEffect(() => {
    const controller = new AbortController();
    lifecycle.current = controller;
    let timer;
    async function poll() {
      if (controller.signal.aborted) return;
      if (!inFlight.current && !lease.messages.busy()) {
        inFlight.current = true;
        setSyncing(true);
        try {
          const cached = await lease.messages.cached(conversation);
          if (controller.signal.aborted) return;
          setRows(cached);
          const result = await lease.messages.sync({ conversation, signal: controller.signal });
          if (controller.signal.aborted) return;
          setRows(result.rows);
          setVerified(result.verified);
          setWarning(result.warning);
          setSyncError('');
        } catch (error) {
          if (!controller.signal.aborted) {
            setVerified(0);
            if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
              invalidated.current?.();
            setSyncError(error.message || 'Unable to check encrypted messages.');
          }
        } finally {
          inFlight.current = false;
          if (!controller.signal.aborted) setSyncing(false);
        }
      }
      if (!controller.signal.aborted) timer = setTimeout(poll, 4000);
    }
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
      if (lifecycle.current === controller) lifecycle.current = null;
    };
  }, [lease, conversation]);
  useEffect(() => {
    if (timeline.current) timeline.current.scrollTop = timeline.current.scrollHeight;
  }, [rows.length]);
  const pending = rows.some((row) => row.status === 'pending');

  async function submit(action) {
    const controller = lifecycle.current;
    if (
      !controller ||
      controller.signal.aborted ||
      inFlight.current ||
      lease.messages.busy() ||
      (action !== 'discardPending' && !verified) ||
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
    setError('');
    try {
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
      inFlight.current = false;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <section className="encrypted-conversation" aria-label="Encrypted messages">
      <div className="encrypted-conversation__status">
        <span>
          {verified
            ? 'End-to-end encrypted · ' +
              verified +
              ' verified ' +
              (verified === 1 ? 'device' : 'devices')
            : syncing
              ? 'Checking verified devices…'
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
            {verified
              ? 'No messages yet. Start the conversation.'
              : 'Verify your contact’s device to start messaging.'}
          </p>
        )}
        {rows.map((row) => (
          <div className={'encrypted-message encrypted-message--' + row.direction} key={row.id}>
            <div className="encrypted-message__bubble">
              <p>
                {row.status === 'failed' || row.status === 'receiving'
                  ? 'Encrypted message unavailable'
                  : row.text}
              </p>
              <span>
                {new Date(row.createdAt).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                })}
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
      </div>
      {(error || syncError || warning) && (
        <p className="encrypted-conversation__error" role="alert">
          {error || syncError || warning}
        </p>
      )}
      {pending && (
        <div className="encrypted-conversation__pending">
          <span>A pending message is saved securely on this device.</span>
          <button
            className="direct-conversation-action"
            type="button"
            disabled={busy || syncing || !verified}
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
          disabled={!verified || pending || busy}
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
          disabled={!verified || pending || busy || syncing || !validText(draft)}
        >
          Send
        </button>
      </form>
    </section>
  );
}
