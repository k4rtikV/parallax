import { useMemo, useState, useSyncExternalStore } from 'react';

import ParallaxWordmark from '../branding/ParallaxWordmark.jsx';
import ChatWorkspace from '../chats/ChatWorkspace.jsx';
import FilesWorkspace from '../files/FilesWorkspace.jsx';
import SettingsWorkspace from '../settings/SettingsWorkspace.jsx';

import useShellViewport from '../../hooks/useShellViewport.js';

import { PREVIEW_CONVERSATIONS } from '../../fixtures/conversations.js';

import { PREVIEW_MESSAGES } from '../../fixtures/messages.js';

import { buildAttachmentIndex } from '../../utils/attachmentIndex.js';

import './AppShell.css';
import './ShellMotion.css';
import './ShellResponsive.css';

const NAVIGATION = Object.freeze([
  { id: 'chats', label: 'Chats' },
  { id: 'files', label: 'Files' },
  { id: 'settings', label: 'Settings' },
]);

const PREVIEW_ACCOUNT = Object.freeze({
  username: '_actvt',
  initial: 'A',
});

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

function PreviewLogoutButton({ onLogout }) {
  return (
    <button
      type="button"
      className="shell-preview-logout"
      aria-label="Log out of development preview"
      title="Log out of development preview"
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

      <span className="shell-preview-logout__label">Log out</span>
    </button>
  );
}

/* ========================================
   APPLICATION TOPBAR
   ======================================== */

function AppTopbar({ activePage, account, onNavigate, onLogout }) {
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

        {typeof onLogout === 'function' && <PreviewLogoutButton onLogout={onLogout} />}
      </div>
    </header>
  );
}

/* ========================================
   APPLICATION FOOTER
   ======================================== */

function AppFooter({ version }) {
  return (
    <footer className="shell-footer">
      <div className="shell-footer__connection">
        <span className="shell-footer__status-dot" aria-hidden="true" />

        <span>Not connected</span>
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
  initialConversationId = null,

  motionPreference: controlledMotionPreference,

  onMotionPreferenceChange,

  onLogout = null,
}) {
  const shellRef = useShellViewport();

  const [activePage, setActivePage] = useState('chats');

  /*
   * The direct shell preview owns its
   * motion preference locally.
   *
   * The integrated flow can provide a
   * preference that survives shell unmounting.
   */

  const [localMotionPreference, setLocalMotionPreference] = useState('system');

  const motionPreference = controlledMotionPreference ?? localMotionPreference;

  const systemReducedMotion = useSyncExternalStore(
    subscribeToSystemMotion,
    getSystemMotionSnapshot,
    getServerMotionSnapshot,
  );

  const motionEnabled = motionPreference === 'system' && !systemReducedMotion;

  const initialSelection = PREVIEW_CONVERSATIONS.some(
    (conversation) => conversation.id === initialConversationId,
  )
    ? initialConversationId
    : null;

  /* ========================================
     SESSION-LOCAL PREVIEW DATA
     ======================================== */

  const [chatData, setChatData] = useState(() => ({
    conversations: PREVIEW_CONVERSATIONS.map((conversation) =>
      conversation.id === initialSelection
        ? {
            ...conversation,
            unread: 0,
          }
        : conversation,
    ),

    messages: { ...PREVIEW_MESSAGES },
  }));

  const attachments = useMemo(
    () => buildAttachmentIndex(chatData, PREVIEW_ACCOUNT.username),
    [chatData],
  );

  /* ========================================
     NAVIGATION
     ======================================== */

  function navigate(nextPage) {
    const isValidPage = NAVIGATION.some((item) => item.id === nextPage);

    if (isValidPage) {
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

  const previewLogout = import.meta.env.DEV && typeof onLogout === 'function' ? onLogout : null;

  /* ========================================
     APPLICATION INTERFACE
     ======================================== */

  return (
    <div ref={shellRef} className="app-shell" data-motion={motionEnabled ? 'on' : 'off'}>
      <AppTopbar
        activePage={activePage}
        account={PREVIEW_ACCOUNT}
        onNavigate={navigate}
        onLogout={previewLogout}
      />

      <main className="shell-content">
        <div className="shell-chat-page" hidden={activePage !== 'chats'}>
          <ChatWorkspace
            chatData={chatData}
            setChatData={setChatData}
            initialConversationId={initialSelection}
          />
        </div>

        <div className="shell-files-page" hidden={activePage !== 'files'}>
          <FilesWorkspace
            attachments={attachments}
            active={activePage === 'files'}
            motionEnabled={motionEnabled}
          />
        </div>

        <div className="shell-settings-page" hidden={activePage !== 'settings'}>
          <SettingsWorkspace
            account={PREVIEW_ACCOUNT}
            version={APP_VERSION}
            attachments={attachments}
            motionPreference={motionPreference}
            motionEnabled={motionEnabled}
            systemReducedMotion={systemReducedMotion}
            onMotionPreferenceChange={updateMotionPreference}
          />
        </div>
      </main>

      <AppFooter version={APP_VERSION} />
    </div>
  );
}

export default AppShell;
