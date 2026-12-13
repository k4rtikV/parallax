import { useMemo, useState, useSyncExternalStore } from 'react';

import ParallaxWordmark from '../branding/ParallaxWordmark.jsx';
import FilesWorkspace from '../files/FilesWorkspace.jsx';
import SettingsWorkspace from '../settings/SettingsWorkspace.jsx';
import InlineNotice from '../feedback/InlineNotice.jsx';

import useShellViewport from '../../hooks/useShellViewport.js';

import { buildAttachmentIndex } from '../../utils/attachmentIndex.js';

import './AppShell.css';
import './ShellMotion.css';
import './ShellResponsive.css';
import './AuthenticatedShell.css';
import '../chats/ChatWorkspace.css';

const NAVIGATION = [
  { id: 'chats', label: 'Chats' },
  { id: 'files', label: 'Files' },
  { id: 'settings', label: 'Settings' },
];

const APP_VERSION = '0.1.0';

const MOTION_QUERY = '(prefers-reduced-motion: reduce)';

/* ========================================
   SYSTEM MOTION PREFERENCE
   ======================================== */

function subscribeToSystemMotion(callback) {
  const media = window.matchMedia(MOTION_QUERY);

  media.addEventListener('change', callback);

  return () => {
    media.removeEventListener('change', callback);
  };
}

function getSystemMotionSnapshot() {
  return window.matchMedia(MOTION_QUERY).matches;
}

function getServerMotionSnapshot() {
  return true;
}

/* ========================================
   LOGOUT CONTROL
   ======================================== */

function LogoutButton({ onLogout, pending }) {
  return (
    <button
      type="button"
      className="shell-preview-logout"
      aria-label="Log out"
      title="Log out"
      disabled={pending}
      onClick={onLogout}
    >
      <svg
        width="17"
        height="17"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M10 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h5" />

        <path d="M9 12h11m-5-5 5 5-5 5" />
      </svg>

      <span className="shell-preview-logout__label">{pending ? 'Working…' : 'Log out'}</span>
    </button>
  );
}

/* ========================================
   APPLICATION TOPBAR
   ======================================== */

function AppTopbar({ activePage, account, onNavigate, onLogout, logoutPending }) {
  const activeIndex = NAVIGATION.findIndex((item) => item.id === activePage);

  return (
    <header className="shell-topbar">
      <div className="shell-topbar__brand">
        <ParallaxWordmark variant="inline" />
      </div>

      <nav
        className="shell-navigation"
        aria-label="Primary navigation"
        style={{
          '--active-index': activeIndex,
        }}
      >
        {NAVIGATION.map((item) => (
          <button
            key={item.id}
            type="button"
            className={['shell-navigation__button', activePage === item.id ? 'is-active' : '']
              .filter(Boolean)
              .join(' ')}
            aria-current={activePage === item.id ? 'page' : undefined}
            onClick={() => onNavigate(item.id)}
          >
            {item.label}
          </button>
        ))}

        <span className="shell-navigation__indicator" aria-hidden="true" />
      </nav>

      <div className="shell-topbar__account">
        <button
          type="button"
          className="shell-account-button"
          aria-label="Open account settings"
          title="Account settings"
          onClick={() => onNavigate('settings')}
        >
          <span className="shell-account-button__username">{account.username}</span>

          <span className="shell-account-button__avatar" aria-hidden="true">
            {account.initial}
          </span>
        </button>

        {typeof onLogout === 'function' && (
          <LogoutButton onLogout={onLogout} pending={logoutPending} />
        )}
      </div>
    </header>
  );
}

/* ========================================
   AUTHENTICATED EMPTY WORKSPACE
   ======================================== */

function EmptyChatWorkspace() {
  return (
    <div className="chat-workspace">
      <aside className="conversation-pane" aria-label="Conversations">
        <div className="conversation-pane__header">
          <h2 className="conversation-pane__title">Conversations</h2>

          <button
            type="button"
            className="new-conversation-button"
            disabled
            aria-label="User discovery is not available yet"
            title="User discovery is not available yet"
          >
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              aria-hidden="true"
            >
              <path d="M12 4v16M4 12h16" />
            </svg>
          </button>
        </div>

        <div className="conversation-list">
          <div className="conversation-list__empty">
            <strong>No conversations yet</strong>

            <p>User discovery and messaging are not available yet.</p>
          </div>
        </div>
      </aside>

      <section className="message-workspace" aria-label="Message workspace">
        <div className="message-workspace__empty">
          <svg
            width="44"
            height="44"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M21 11.5a8.4 8.4 0 0 1-9 8.5 9.5 9.5 0 0 1-4-.9L3 21l1.9-5a8.4 8.4 0 0 1-1-4.5A8.4 8.4 0 0 1 12 3a8.4 8.4 0 0 1 9 8.5Z" />

            <path d="M8 11h8M8 14h5" />
          </svg>

          <h2>You're signed in.</h2>

          <p>
            Private conversations will become available when encrypted messaging is implemented.
          </p>
        </div>
      </section>
    </div>
  );
}

/* ========================================
   APPLICATION FOOTER
   ======================================== */

function AppFooter({ version, preview }) {
  return (
    <footer className="shell-footer">
      <div className="shell-footer__connection">
        <span
          className={[
            'shell-footer__status-dot',

            preview ? '' : 'shell-footer__status-dot--authenticated',
          ]
            .filter(Boolean)
            .join(' ')}
          aria-hidden="true"
        />

        <span>{preview ? 'Not connected' : 'Signed in'}</span>
      </div>

      <div className="shell-footer__storage">Storage —</div>

      <div className="shell-footer__version">v{version}</div>
    </footer>
  );
}

/* ========================================
   APPLICATION SHELL
   ======================================== */

function AppShell({
  account,

  preview = null,

  sessionId = null,

  sessionRevision = 0,

  motionPreference: controlledMotionPreference,

  onMotionPreferenceChange,

  onLogout = null,

  onSessionAction,

  onSessionInvalidated,

  logoutPending = false,

  logoutError = '',

  onDismissLogoutError,
}) {
  const shellRef = useShellViewport();

  const isPreview = import.meta.env.DEV && Boolean(preview);

  const displayAccount = {
    ...account,

    initial: account.username.slice(1, 2).toUpperCase(),
  };

  const [activePage, setActivePage] = useState('chats');

  const [localMotionPreference, setLocalMotionPreference] = useState('system');

  const motionPreference = controlledMotionPreference ?? localMotionPreference;

  const systemReducedMotion = useSyncExternalStore(
    subscribeToSystemMotion,

    getSystemMotionSnapshot,

    getServerMotionSnapshot,
  );

  const motionEnabled = motionPreference === 'system' && !systemReducedMotion;

  /* ========================================
     ISOLATED PREVIEW DATA
     ======================================== */

  const [chatData, setChatData] = useState(() =>
    isPreview
      ? preview.chatData
      : {
          conversations: [],

          messages: {},
        },
  );

  const attachments = useMemo(
    () =>
      buildAttachmentIndex(
        chatData,

        account.username,
      ),

    [chatData, account.username],
  );

  const PreviewChatWorkspace = isPreview ? preview.ChatWorkspace : null;

  /* ========================================
     NAVIGATION
     ======================================== */

  function navigate(nextPage) {
    const validPage = NAVIGATION.some((item) => item.id === nextPage);

    if (validPage) {
      setActivePage(nextPage);
    }
  }

  /* ========================================
     MOTION PREFERENCE
     ======================================== */

  function updateMotionPreference(preference) {
    if (preference !== 'system' && preference !== 'reduced') {
      return;
    }

    if (typeof onMotionPreferenceChange === 'function') {
      onMotionPreferenceChange(preference);

      return;
    }

    setLocalMotionPreference(preference);
  }

  /* ========================================
     APPLICATION INTERFACE
     ======================================== */

  return (
    <div ref={shellRef} className="app-shell" data-motion={motionEnabled ? 'on' : 'off'}>
      <AppTopbar
        activePage={activePage}
        account={displayAccount}
        onNavigate={navigate}
        onLogout={onLogout}
        logoutPending={logoutPending}
      />

      <main className="shell-content">
        {logoutError && (
          <div className="shell-auth-notice">
            <InlineNotice
              notice={{
                kind: 'error',

                title: 'Session action not confirmed',

                message: logoutError,
              }}
              onDismiss={onDismissLogoutError}
            />
          </div>
        )}

        <div className="shell-chat-page" hidden={activePage !== 'chats'}>
          {PreviewChatWorkspace ? (
            <PreviewChatWorkspace chatData={chatData} setChatData={setChatData} />
          ) : (
            <EmptyChatWorkspace />
          )}
        </div>

        <div className="shell-files-page" hidden={activePage !== 'files'}>
          <FilesWorkspace
            attachments={attachments}
            active={activePage === 'files'}
            motionEnabled={motionEnabled}
            preview={isPreview}
          />
        </div>

        <div className="shell-settings-page" hidden={activePage !== 'settings'}>
          <SettingsWorkspace
            account={displayAccount}
            version={APP_VERSION}
            attachments={attachments}
            motionPreference={motionPreference}
            motionEnabled={motionEnabled}
            systemReducedMotion={systemReducedMotion}
            onMotionPreferenceChange={updateMotionPreference}
            preview={isPreview}
            active={activePage === 'settings'}
            sessionId={sessionId}
            sessionRevision={sessionRevision}
            sessionBusy={logoutPending}
            onSessionAction={onSessionAction}
            onSessionInvalidated={onSessionInvalidated}
          />
        </div>
      </main>

      <AppFooter version={APP_VERSION} preview={isPreview} />
    </div>
  );
}

export default AppShell;
