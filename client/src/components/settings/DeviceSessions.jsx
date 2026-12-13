import { useEffect, useRef, useState } from 'react';

import { listSessions } from '../../api/authApi.js';

import './DeviceSessions.css';

const MAX_SESSIONS = 5;

const dateFormatter = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'short',
});

function formatDate(value) {
  return dateFormatter.format(new Date(value));
}

/* ========================================
   DEVICE ICON
   ======================================== */

function SessionIcon() {
  return (
    <svg
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="3" y="4" width="18" height="13" rx="2" />

      <path d="M8 21h8M12 17v4" />
    </svg>
  );
}

/* ========================================
   INDIVIDUAL SESSION
   ======================================== */

function SessionCard({ session, busy, onRevoke }) {
  const facts = [
    {
      label: 'Signed in',
      value: session.createdAt,
    },
    {
      label: 'Last recorded activity',
      value: session.lastActivityAt,
    },
    {
      label: 'Inactivity expiry',
      value: session.expiresAt,
    },
    {
      label: 'Absolute expiry',
      value: session.absoluteExpiresAt,
    },
  ];

  return (
    <article
      className={['device-session', session.current ? 'is-current' : ''].filter(Boolean).join(' ')}
    >
      <header className="device-session__header">
        <span className="device-session__icon">
          <SessionIcon />
        </span>

        <div className="device-session__identity">
          <strong>{session.current ? 'Current session' : 'Another session'}</strong>

          <span>{session.current ? 'This browser' : `Session · ${session.id.slice(0, 8)}`}</span>
        </div>

        {session.current && <span className="device-session__current">Current</span>}
      </header>

      <dl className="device-session__facts">
        {facts.map((fact) => (
          <div key={fact.label}>
            <dt>{fact.label}</dt>

            <dd>
              <time dateTime={fact.value}>{formatDate(fact.value)}</time>
            </dd>
          </div>
        ))}
      </dl>

      <button
        type="button"
        className="device-action device-action--danger"
        disabled={busy}
        onClick={() => onRevoke(session)}
      >
        {session.current ? 'Log out this session' : 'Revoke session'}
      </button>
    </article>
  );
}

/* ========================================
   DESTRUCTIVE ACTION CONFIRMATION
   ======================================== */

function SessionConfirmation({ confirmation, busy, onCancel, onConfirm }) {
  const isAll = confirmation.kind === 'logout-all';

  const title = isAll
    ? 'Log out everywhere?'
    : confirmation.current
      ? 'Log out this session?'
      : 'Revoke this session?';

  const description = isAll
    ? 'All active sessions for this account will be revoked, including this browser.'
    : confirmation.current
      ? 'You will need to sign in again to use Parallax.'
      : 'The selected session will lose authenticated access. This browser will remain signed in.';

  const confirmationRef = useRef(null);

  useEffect(() => {
    confirmationRef.current?.focus();
  }, []);

  return (
    <div
      ref={confirmationRef}
      className="device-confirmation"
      role="group"
      aria-labelledby="device-confirmation-title"
      tabIndex={-1}
    >
      <strong id="device-confirmation-title">{title}</strong>

      <p>{description}</p>

      <div className="device-confirmation__actions">
        <button type="button" className="device-action" disabled={busy} onClick={onCancel}>
          Cancel
        </button>

        <button
          type="button"
          className="device-action device-action--danger"
          disabled={busy}
          onClick={onConfirm}
        >
          {isAll ? 'Log out all' : 'Confirm'}
        </button>
      </div>
    </div>
  );
}

/* ========================================
   LIVE SESSION MANAGEMENT
   ======================================== */

function DeviceSessions({
  sessionId,
  sessionRevision,
  active,
  busy,
  onSessionAction,
  onSessionInvalidated,
}) {
  const [sessions, setSessions] = useState([]);

  const [status, setStatus] = useState('loading');

  const [error, setError] = useState('');

  const [notice, setNotice] = useState('');

  const [revision, setRevision] = useState(0);

  const [confirmation, setConfirmation] = useState(null);

  const actionLock = useRef(false);

  const mountedRef = useRef(false);

  const refreshButtonRef = useRef(null);

  useEffect(() => {
    mountedRef.current = true;

    return () => {
      mountedRef.current = false;
    };
  }, []);

  /* ======================================
     LOAD ACTIVE SESSIONS
     ====================================== */

  useEffect(() => {
    if (!active || busy) {
      return;
    }

    const controller = new AbortController();

    setStatus('loading');
    setError('');
    setConfirmation(null);

    async function loadSessions() {
      try {
        const result = await listSessions(sessionId, controller.signal);

        if (controller.signal.aborted) {
          return;
        }

        setSessions(result);
        setStatus('ready');
      } catch (requestError) {
        if (controller.signal.aborted) {
          return;
        }

        setSessions([]);

        setStatus('error');

        setError(requestError.message || 'Unable to retrieve active sessions.');

        /*
         * Never continue displaying a
         * session list belonging to a
         * different authenticated identity.
         */

        if (requestError.status === 401 || requestError.code === 'SESSION_CHANGED') {
          onSessionInvalidated();
        }
      }
    }

    void loadSessions();

    return () => {
      controller.abort();
    };
  }, [active, busy, sessionId, sessionRevision, revision, onSessionInvalidated]);

  function refreshSessions() {
    if (busy || actionLock.current) {
      return;
    }

    setNotice('');
    setConfirmation(null);

    setRevision((current) => current + 1);
  }

  function requestRevocation(session) {
    setNotice('');

    setConfirmation({
      kind: 'revoke',
      id: session.id,
      current: session.current,
    });
  }

  function cancelConfirmation() {
    setConfirmation(null);

    refreshButtonRef.current?.focus({
      preventScroll: true,
    });
  }

  /* ======================================
     EXECUTE CONFIRMED ACTION
     ====================================== */

  async function confirmAction() {
    if (!confirmation || busy || actionLock.current) {
      return;
    }

    const action = confirmation;

    actionLock.current = true;

    setConfirmation(null);
    setNotice('');

    try {
      const completed = await onSessionAction(
        action.kind,

        action.id ?? null,
      );

      if (!mountedRef.current) {
        return;
      }

      if (completed && action.kind === 'revoke' && !action.current) {
        setNotice('The selected session has been revoked.');
      }

      setRevision((current) => current + 1);
    } finally {
      actionLock.current = false;
    }
  }

  return (
    <div className="device-sessions" aria-busy={busy || status === 'loading'}>
      <div className="device-sessions__summary">
        <div>
          <span>Active sessions</span>

          <strong>{status === 'ready' ? `${sessions.length} / ${MAX_SESSIONS}` : '—'}</strong>
        </div>

        <button
          ref={refreshButtonRef}
          type="button"
          className="device-action"
          disabled={busy || status === 'loading'}
          onClick={refreshSessions}
        >
          Refresh
        </button>
      </div>

      {status === 'ready' && (
        <div className="device-sessions__meter" aria-hidden="true">
          <span
            style={{
              width: `${(sessions.length / MAX_SESSIONS) * 100}%`,
            }}
          />
        </div>
      )}

      {notice && (
        <p className="device-sessions__success" role="status">
          {notice}
        </p>
      )}

      {confirmation && (
        <SessionConfirmation
          key={`${confirmation.kind}:${confirmation.id}`}
          confirmation={confirmation}
          busy={busy}
          onCancel={cancelConfirmation}
          onConfirm={confirmAction}
        />
      )}

      {status === 'loading' && (
        <p className="device-sessions__status" role="status">
          Retrieving active sessions…
        </p>
      )}

      {status === 'error' && (
        <p className="device-sessions__error" role="alert">
          {error}
        </p>
      )}

      {status === 'ready' && (
        <div className="device-sessions__list">
          {sessions.map((session) => (
            <SessionCard
              key={session.id}
              session={session}
              busy={busy}
              onRevoke={requestRevocation}
            />
          ))}
        </div>
      )}

      <div className="device-sessions__logout-all">
        <div>
          <strong>Log out everywhere</strong>

          <p>Revoke all active sessions belonging to your account.</p>
        </div>

        <button
          type="button"
          className="device-action device-action--danger"
          disabled={busy || status !== 'ready'}
          onClick={() => {
            setNotice('');

            setConfirmation({
              kind: 'logout-all',
              current: true,
            });
          }}
        >
          Log out all
        </button>
      </div>

      <p className="device-sessions__note">
        These are authenticated sessions, not cryptographically verified devices. Last activity is
        persisted at intervals and may not reflect the exact moment of your most recent interaction.
      </p>
    </div>
  );
}

export default DeviceSessions;
