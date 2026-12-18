import { useLayoutEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { AUTH_LIMITS, usernameSchema, normalizeUsername } from '@parallax/shared';

import { findUserByUsername } from '../../api/authApi.js';
import { captureDiscoveryElements, morphDiscoveryElements } from '../../utils/conversationMorph.js';

import './ConversationMotion.css';

const PREFIX = AUTH_LIMITS.USERNAME_PREFIX;

function DiscoveryForm({ account, sessionId, onClose, onOpen, onSessionInvalidated }) {
  const [username, setUsername] = useState(PREFIX);
  const [status, setStatus] = useState('idle');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const requestRef = useRef(null);
  const validation = usernameSchema.safeParse(username);

  function cancelRequest() {
    requestRef.current?.abort();
    requestRef.current = null;
  }

  useLayoutEffect(() => cancelRequest, []);

  function handleChange(event) {
    cancelRequest();
    const value = event.target.value.trimStart();
    setUsername(value.startsWith(PREFIX) ? value : PREFIX + value);
    setResult(null);
    setStatus('idle');
    setError('');
  }

  async function handleSearch(event) {
    event.preventDefault();
    if (!validation.success || requestRef.current) return;

    setResult(null);
    setError('');
    const canonical = normalizeUsername(username);

    if (canonical === account.username) {
      setStatus('self');
      return;
    }

    const controller = new AbortController();
    requestRef.current = controller;
    setStatus('loading');

    try {
      const user = await findUserByUsername(canonical, sessionId, controller.signal);
      if (requestRef.current !== controller || controller.signal.aborted) return;

      setResult(user);
      setStatus(user ? 'found' : 'missing');
    } catch (requestError) {
      if (requestRef.current !== controller || controller.signal.aborted) return;

      setError(requestError.message || 'Unable to complete the lookup.');
      setStatus('error');

      if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(requestError.code)) {
        onSessionInvalidated?.();
      }
    } finally {
      if (requestRef.current === controller) requestRef.current = null;
    }
  }

  async function handleOpen() {
    if (!result || requestRef.current) return;
    const controller = new AbortController();
    requestRef.current = controller;
    setStatus('opening');
    setError('');
    try {
      await onOpen(result, controller.signal);
      if (requestRef.current === controller && !controller.signal.aborted) onClose();
    } catch (requestError) {
      if (requestRef.current !== controller || controller.signal.aborted) return;
      setError(requestError.message || 'Unable to open this conversation.');
      setStatus('error');
      if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(requestError.code))
        onSessionInvalidated?.();
    } finally {
      if (requestRef.current === controller) requestRef.current = null;
    }
  }

  let feedback = 'Search using an exact username.';
  if (username !== PREFIX && !validation.success) feedback = validation.error.issues[0].message;
  else if (status === 'loading') feedback = 'Searching…';
  else if (status === 'opening') feedback = 'Opening conversation…';
  else if (status === 'self') feedback = 'You cannot start a conversation with yourself.';
  else if (status === 'missing') feedback = 'No matching user found.';
  else if (status === 'found') feedback = 'Matching user found.';
  else if (status === 'error') feedback = error;

  return (
    <section
      className="user-discovery"
      id="user-discovery"
      aria-label="Find user"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          onClose();
        }
      }}
    >
      <h3 className="user-discovery__title">New conversation</h3>

      <form className="user-discovery__form" onSubmit={handleSearch} noValidate>
        <label className="user-discovery__label" htmlFor="discovery-username">
          Exact username
        </label>

        <div className="user-discovery__input">
          <span className="user-discovery__outline" aria-hidden="true" />
          <input
            id="discovery-username"
            value={username}
            disabled={status === 'opening'}
            onChange={handleChange}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-describedby="discovery-feedback"
            aria-invalid={username !== PREFIX && !validation.success}
          />
        </div>

        <button
          type="submit"
          className="user-discovery__submit"
          disabled={!validation.success || status === 'loading' || status === 'opening'}
        >
          {status === 'loading' ? 'Searching…' : 'Find user'}
        </button>

        <div className="user-discovery__feedback" id="discovery-feedback" role="status">
          {feedback}
        </div>
      </form>

      {result && (
        <button
          type="button"
          className="user-discovery__result"
          onClick={() => void handleOpen()}
          disabled={status === 'opening'}
        >
          <span className="conversation-avatar" aria-hidden="true">
            {result.username.slice(1, 2).toUpperCase()}
          </span>
          <span className="user-discovery__identity">
            <strong>{result.username}</strong>
            <span>{status === 'opening' ? 'Opening…' : 'Open conversation'}</span>
          </span>
        </button>
      )}
    </section>
  );
}

function AuthenticatedDiscovery({ account, sessionId, disabled, onOpen, onSessionInvalidated }) {
  const [open, setOpen] = useState(false);
  const headerRef = useRef(null);
  const motionRef = useRef(null);
  const transitionLock = useRef(false);

  useLayoutEffect(() => () => motionRef.current?.cancel(), []);

  async function toggle(nextOpen) {
    if (transitionLock.current || nextOpen === open || disabled) return;
    const workspace = headerRef.current?.closest('.chat-workspace');
    if (!workspace) return;

    transitionLock.current = true;
    try {
      const sources = captureDiscoveryElements(workspace, open);
      flushSync(() => setOpen(nextOpen));
      const targets = captureDiscoveryElements(workspace, nextOpen);
      const motion = morphDiscoveryElements(sources, targets, !nextOpen);
      if (motion) {
        motionRef.current = motion;
        await motion.finished;
      }
    } finally {
      motionRef.current = null;
      transitionLock.current = false;
      if (
        headerRef.current?.isConnected &&
        workspace.getClientRects().length > 0 &&
        (document.activeElement === document.body || workspace.contains(document.activeElement))
      ) {
        workspace
          .querySelector(nextOpen ? '#discovery-username' : '.new-conversation-button')
          ?.focus();
      }
    }
  }

  return (
    <>
      <div className="conversation-pane__header" ref={headerRef}>
        <h2 className="conversation-pane__title">Conversations</h2>
        <button
          type="button"
          className="new-conversation-button"
          disabled={disabled || !sessionId}
          aria-label={open ? 'Close user discovery' : 'Start a new conversation'}
          aria-expanded={open}
          aria-controls={open ? 'user-discovery' : undefined}
          title={open ? 'Close' : 'New conversation'}
          onClick={() => void toggle(!open)}
        >
          {open ? (
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              aria-hidden="true"
            >
              <path d="m6 6 12 12M18 6 6 18" />
            </svg>
          ) : (
            <span className="new-conversation-plus" aria-hidden="true">
              <span className="new-conversation-plus__vertical" />
              <span className="new-conversation-plus__horizontal" />
            </span>
          )}
        </button>
      </div>
      {open && !disabled && sessionId && (
        <DiscoveryForm
          account={account}
          sessionId={sessionId}
          onClose={() => void toggle(false)}
          onOpen={onOpen}
          onSessionInvalidated={onSessionInvalidated}
        />
      )}
    </>
  );
}

export default AuthenticatedDiscovery;
