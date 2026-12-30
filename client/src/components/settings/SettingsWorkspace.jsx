import { useLayoutEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { summarizeAttachments } from '../../utils/attachmentIndex.js';

import { formatFileSize } from '../../utils/messageUtils.js';

import DeviceSessions from './DeviceSessions.jsx';
import EncryptionDevices from './EncryptionDevices.jsx';

import './SettingsWorkspace.css';

const SECTIONS = [
  { id: 'account', label: 'Account' },

  { id: 'security', label: 'Privacy & security' },

  { id: 'devices', label: 'Devices' },

  { id: 'encryption-devices', label: 'Encryption devices' },

  { id: 'storage', label: 'Storage' },

  { id: 'appearance', label: 'Appearance' },

  { id: 'motion', label: 'Motion' },

  { id: 'about', label: 'About' },
];

/* ========================================
   SHARED SETTINGS COMPONENTS
   ======================================== */

function SettingsSection({ title, description, children }) {
  return (
    <section className="settings-section" aria-labelledby="settings-section-heading">
      <header className="settings-section__header">
        <h2 id="settings-section-heading">{title}</h2>

        <p>{description}</p>
      </header>

      <div className="settings-section__body">{children}</div>
    </section>
  );
}

function SettingsRow({ title, description, children }) {
  return (
    <div className="settings-row">
      <div className="settings-row__details">
        <h3>{title}</h3>

        {description && <p>{description}</p>}
      </div>

      {children && <div className="settings-row__value">{children}</div>}
    </div>
  );
}

function Availability({ children = 'Pending' }) {
  return <span className="settings-availability">{children}</span>;
}

function Value({ children }) {
  return <span className="settings-value">{children}</span>;
}

function SettingsNote({ children }) {
  return <p className="settings-note">{children}</p>;
}

/* ========================================
   ACCOUNT
   ======================================== */

function AccountSettings({ account, preview }) {
  return (
    <SettingsSection title="Account" description="Manage your Parallax identity.">
      <div className="settings-profile">
        <div className="settings-profile__avatar" aria-hidden="true">
          {account.initial}
        </div>

        <div className="settings-profile__identity">
          <strong>{account.username}</strong>

          <span>{preview ? 'Development preview account' : 'Authenticated account'}</span>
        </div>
      </div>

      <SettingsRow
        title="Username"
        description="Your unique Parallax identity, beginning with an underscore."
      >
        <Value>{account.username}</Value>
      </SettingsRow>

      {!preview && account.createdAt && (
        <SettingsRow title="Member since">
          <Value>
            {new Intl.DateTimeFormat(
              undefined,

              {
                day: 'numeric',

                month: 'long',

                year: 'numeric',
              },
            ).format(new Date(account.createdAt))}
          </Value>
        </SettingsRow>
      )}

      <SettingsRow
        title="Recovery email"
        description="Optional verified email for account recovery."
      >
        <Availability>Not connected</Availability>
      </SettingsRow>

      <SettingsRow title="Change password" description="Manage your authentication credentials.">
        <Availability />
      </SettingsRow>

      <SettingsRow
        title="Delete account"
        description="Account deletion and associated data-retention policy."
      >
        <Availability />
      </SettingsRow>

      <SettingsNote>
        {preview
          ? 'Account management requires real authentication.'
          : 'Recovery email, password changes and account deletion are not implemented yet.'}
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   PRIVACY AND SECURITY
   ======================================== */

function SecuritySettings({ preview, deviceTrust }) {
  return (
    <SettingsSection
      title="Privacy & security"
      description="Manage the security of your conversations and identity."
    >
      <SettingsRow
        title="End-to-end encryption"
        description="Direct messages use end-to-end encryption. Encrypted attachments are planned."
      >
        {preview ? <Availability>Preview only</Availability> : <Value>Messages</Value>}
      </SettingsRow>

      <SettingsRow
        title="Identity verification"
        description="Compare and verify each contact device fingerprint in Chats."
      >
        {preview ? <Availability>Preview only</Availability> : <Value>Per device</Value>}
      </SettingsRow>

      <SettingsRow
        title="Encryption keys"
        description="Authorize your own devices under Encryption devices. Recovery is planned."
      >
        {preview ? <Availability>Preview only</Availability> : <Value>Staged</Value>}
      </SettingsRow>

      <SettingsRow title="User discovery" description="Exact, case-insensitive username lookup.">
        {preview ? <Value>Preview only</Value> : <Value>Available</Value>}
      </SettingsRow>

      <SettingsRow
        title="Local message storage"
        description={
          preview
            ? 'Preview messages remain in memory only.'
            : 'Encrypted history is stored locally in this browser.'
        }
      >
        <Value>{preview ? 'Session only' : 'Encrypted locally'}</Value>
      </SettingsRow>

      <SettingsNote>
        Account authentication, account-device authorization, and contact verification are separate.
        {deviceTrust?.enforced
          ? ' Account-device delivery authorization is enforced.'
          : ' See Encryption devices for authorization status.'}
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   LIVE DEVICES AND SESSION MANAGEMENT
   ======================================== */

function DeviceSettings({
  preview,
  active,
  sessionId,
  sessionRevision,
  sessionBusy,
  onSessionAction,
  onSessionInvalidated,
}) {
  return (
    <SettingsSection title="Devices" description="Review and manage your authenticated sessions.">
      {preview ? (
        <>
          <SettingsRow title="Current session">
            <Availability>Unauthenticated</Availability>
          </SettingsRow>

          <SettingsNote>
            The standalone development preview has no authenticated sessions.
          </SettingsNote>
        </>
      ) : (
        <DeviceSessions
          active={active}
          sessionId={sessionId}
          sessionRevision={sessionRevision}
          busy={sessionBusy}
          onSessionAction={onSessionAction}
          onSessionInvalidated={onSessionInvalidated}
        />
      )}

      <SettingsNote>
        Sign-in sessions are separate from encryption devices. Use Encryption devices to manage
        cryptographic authorization.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   STORAGE
   ======================================== */

function StorageSettings({ attachments, preview }) {
  const uploaded = summarizeAttachments(
    attachments.filter((file) => file.direction === 'uploaded'),
  );

  const received = summarizeAttachments(
    attachments.filter((file) => file.direction === 'received'),
  );

  return (
    <SettingsSection title="Storage" description="Review attachments and planned storage policies.">
      <div className="settings-storage-summary">
        <div>
          <span>Uploaded attachment references</span>

          <strong>{formatFileSize(uploaded.bytes)}</strong>

          <small>{uploaded.count} files</small>
        </div>

        <div>
          <span>Received attachment references</span>

          <strong>{formatFileSize(received.bytes)}</strong>

          <small>{received.count} files</small>
        </div>
      </div>

      <SettingsRow
        title="Personal storage quota"
        description="Planned maximum stored attachment allocation per uploader."
      >
        <Value>250 MB</Value>
      </SettingsRow>

      <SettingsRow
        title="Maximum attachment size"
        description="Maximum original file size before encryption overhead."
      >
        <Value>50 MB</Value>
      </SettingsRow>

      <SettingsRow
        title="Conditional cleanup"
        description="Attachments become eligible for storage-pressure cleanup after 30 days."
      >
        <Value>30 days</Value>
      </SettingsRow>

      <SettingsRow
        title="Message history"
        description="Text messages will not be automatically deleted by attachment cleanup."
      >
        <Value>Retained</Value>
      </SettingsRow>

      <SettingsRow
        title="Actual cloud usage"
        description="Authoritative encrypted storage accounting."
      >
        <Availability>Unavailable</Availability>
      </SettingsRow>

      <details className="settings-policy">
        <summary>Free-tier quota circuit breaker</summary>

        <p>Planned global storage-pressure safeguards for the attachment service.</p>

        <dl className="settings-policy__limits">
          <div>
            <dt>Warning threshold</dt>

            <dd>6 GB</dd>
          </div>

          <div>
            <dt>Conditional cleanup threshold</dt>

            <dd>7 GB</dd>
          </div>

          <div>
            <dt>Upload cutoff</dt>

            <dd>8 GB</dd>
          </div>

          <div>
            <dt>Resume threshold</dt>

            <dd>Below 6 GB</dd>
          </div>
        </dl>

        <p>
          Cleanup prioritizes eligible older attachments. Files younger than 30 days are protected
          from automatic cleanup. Files do not expire solely because they reach 30 days of age.
        </p>

        <p>
          Uploads may resume only when storage and operation-quota checks permit them. These
          safeguards are not active yet.
        </p>
      </details>

      <SettingsNote>
        {preview
          ? 'These statistics represent preview attachment references, not actual cloud usage.'
          : 'Cloud storage is not connected. The displayed storage limits are planned policies, not active enforcement.'}
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   APPEARANCE
   ======================================== */

function AppearanceSettings() {
  const palette = [
    {
      id: 'background',

      label: 'Background',

      value: '#09090C',
    },

    {
      id: 'surface',

      label: 'Surface',

      value: '#111116',
    },

    {
      id: 'accent',

      label: 'Accent',

      value: '#A99BFA',
    },

    {
      id: 'text',

      label: 'Text',

      value: '#EEEEEF',
    },
  ];

  return (
    <SettingsSection title="Appearance" description="Parallax's visual identity.">
      <SettingsRow title="Theme" description="Near-black surfaces with lavender accents.">
        <Value>Graphite / Lavender</Value>
      </SettingsRow>

      <div className="settings-palette">
        {palette.map((item) => (
          <div key={item.id}>
            <span className={`settings-swatch settings-swatch--${item.id}`} />

            <strong>{item.label}</strong>

            <small>{item.value}</small>
          </div>
        ))}
      </div>

      <SettingsNote>Parallax currently uses one consistent dark theme.</SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   MOTION
   ======================================== */

function MotionSettings({
  motionPreference,
  motionEnabled,
  systemReducedMotion,
  onMotionPreferenceChange,
}) {
  return (
    <SettingsSection title="Motion" description="Control Parallax's interface animations.">
      <fieldset className="settings-motion">
        <legend>Animation preference</legend>

        <label className="settings-motion__option">
          <input
            type="radio"
            name="motion-preference"
            value="system"
            checked={motionPreference === 'system'}
            onChange={() => onMotionPreferenceChange('system')}
          />

          <span>
            <strong>System default</strong>

            <small>Follow your operating system's reduced-motion setting.</small>
          </span>
        </label>

        <label className="settings-motion__option">
          <input
            type="radio"
            name="motion-preference"
            value="reduced"
            checked={motionPreference === 'reduced'}
            onChange={() => onMotionPreferenceChange('reduced')}
          />

          <span>
            <strong>Reduced motion</strong>

            <small>Disable decorative animations and geometric transformations.</small>
          </span>
        </label>
      </fieldset>

      <SettingsRow title="Current system preference">
        <Value>{systemReducedMotion ? 'Reduced motion' : 'Standard motion'}</Value>
      </SettingsRow>

      <SettingsRow title="Effective application motion">
        <Value>{motionEnabled ? 'Enabled' : 'Disabled'}</Value>
      </SettingsRow>

      <SettingsNote>
        Your preference takes effect immediately and remains available after logout. It currently
        resets on page refresh.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   ABOUT
   ======================================== */

function AboutSettings({ version, preview }) {
  return (
    <SettingsSection title="About Parallax" description="Application information.">
      <SettingsRow title="Application version">
        <Value>v{version}</Value>
      </SettingsRow>

      <SettingsRow title="Environment">
        <Value>{preview ? 'Development preview' : 'Authenticated development'}</Value>
      </SettingsRow>

      <SettingsRow title="Account authentication">
        <Value>{preview ? 'Not connected' : 'Implemented'}</Value>
      </SettingsRow>

      <SettingsRow title="Encryption">
        <Availability>Not implemented</Availability>
      </SettingsRow>

      <SettingsNote>
        Parallax is being developed as a privacy-first messaging and file-sharing application.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   SETTINGS WORKSPACE
   ======================================== */

function SettingsWorkspace({
  account,

  version,

  attachments,

  motionPreference,

  motionEnabled,

  systemReducedMotion,

  onMotionPreferenceChange,

  preview = false,

  active = true,

  sessionId = null,

  sessionRevision = 0,

  sessionBusy = false,

  onSessionAction,

  lease,
  deviceTrust,
  onOpenChats,

  onSessionInvalidated,
}) {
  const [section, setSection] = useState('account');

  const stageRef = useRef(null);
  const trackRef = useRef(null);
  const snapshotRef = useRef(null);
  const faceRef = useRef(null);
  const cancelRef = useRef(null);

  useLayoutEffect(() => {
    return () => cancelRef.current?.();
  }, [active, motionEnabled, systemReducedMotion, motionPreference]);

  function selectSection(next) {
    if (!active || next === section) return;
    cancelRef.current?.();

    const stage = stageRef.current;
    const track = trackRef.current;
    const snapshot = snapshotRef.current;
    const media = window.matchMedia('(prefers-reduced-motion: reduce)');
    const depth = stage.getBoundingClientRect().width / 2;
    if (
      !motionEnabled ||
      motionPreference === 'reduced' ||
      systemReducedMotion ||
      media.matches ||
      !track.animate ||
      !depth
    ) {
      setSection(next);
      return;
    }

    // Keep only one live panel, including when leaving Devices.
    const current = faceRef.current;
    const copy = current.cloneNode(true);
    copy.querySelectorAll('[id], [name], [aria-labelledby]').forEach((node) => {
      node.removeAttribute('id');
      node.removeAttribute('name');
      node.removeAttribute('aria-labelledby');
    });
    snapshot.replaceChildren(copy);
    copy.scrollTop = current.scrollTop;
    const index = (id) => SECTIONS.findIndex((item) => item.id === id);
    const angle = index(next) > index(section) ? 90 : -90;
    const animations = [];

    function finish() {
      if (cancelRef.current !== finish) return;
      cancelRef.current = null;
      window.removeEventListener('resize', finish);
      window.visualViewport?.removeEventListener('resize', finish);
      media.removeEventListener('change', finish);
      animations.forEach((animation) => animation.cancel());
      snapshot.replaceChildren();
      stage.inert = false;
      stage.classList.remove('is-turning');
      stage.style.removeProperty('--settings-depth');
      stage.style.removeProperty('--settings-angle');
    }

    cancelRef.current = finish;
    stage.inert = true;
    stage.style.setProperty('--settings-depth', depth + 'px');
    stage.style.setProperty('--settings-angle', angle + 'deg');
    stage.classList.add('is-turning');
    window.addEventListener('resize', finish);
    window.visualViewport?.addEventListener('resize', finish);
    media.addEventListener('change', finish);

    flushSync(() => setSection(next));
    if (cancelRef.current !== finish) return;

    // Match Files / CubeView for both directions.
    const options = { duration: 450, easing: 'cubic-bezier(0.65, 0, 0.35, 1)', fill: 'both' };
    const clear = { filter: 'blur(0px)', opacity: 1 };
    const blurred = { filter: 'blur(4px)', opacity: 0.65 };
    try {
      animations.push(
        track.animate(
          [0, -angle].map((degrees) => ({
            transform: 'translateZ(' + -depth + 'px) rotateY(' + degrees + 'deg)',
          })),
          options,
        ),
      );
      animations.push(copy.animate([clear, blurred], options));
      animations.push(faceRef.current.animate([blurred, clear], options));
      Promise.allSettled(animations.map((animation) => animation.finished)).then(finish);
    } catch {
      finish();
    }
  }

  let content;

  /* ========================================
     ACTIVE SETTINGS SECTION
     ======================================== */

  switch (section) {
    case 'security':
      content = <SecuritySettings preview={preview} deviceTrust={deviceTrust} />;

      break;

    case 'devices':
      content = (
        <DeviceSettings
          preview={preview}
          active={active}
          sessionId={sessionId}
          sessionRevision={sessionRevision}
          sessionBusy={sessionBusy}
          onSessionAction={onSessionAction}
          onSessionInvalidated={onSessionInvalidated}
        />
      );

      break;

    case 'encryption-devices':
      content = (
        <SettingsSection
          title="Encryption devices"
          description="Manage the devices authorized to act for your account."
        >
          {preview ? (
            <SettingsNote>
              Encryption device authorization requires a signed-in account.
            </SettingsNote>
          ) : active && !sessionBusy ? (
            <EncryptionDevices
              key={`${account.id}:${sessionId}:${sessionRevision}:${lease?.identity.deviceId ?? 'locked'}`}
              username={account.username}
              lease={lease}
              deviceTrust={deviceTrust}
              onOpenChats={onOpenChats}
              onSessionInvalidated={onSessionInvalidated}
            />
          ) : null}
        </SettingsSection>
      );
      break;

    case 'storage':
      content = <StorageSettings attachments={attachments} preview={preview} />;

      break;

    case 'appearance':
      content = <AppearanceSettings />;

      break;

    case 'motion':
      content = (
        <MotionSettings
          motionPreference={motionPreference}
          motionEnabled={motionEnabled}
          systemReducedMotion={systemReducedMotion}
          onMotionPreferenceChange={onMotionPreferenceChange}
        />
      );

      break;

    case 'about':
      content = <AboutSettings version={version} preview={preview} />;

      break;

    default:
      content = <AccountSettings account={account} preview={preview} />;
  }

  /* ========================================
     SETTINGS INTERFACE
     ======================================== */

  return (
    <section className="settings-workspace" aria-labelledby="settings-heading">
      <header className="settings-workspace__header">
        <h1 id="settings-heading">Settings</h1>

        <p>Manage your Parallax experience.</p>
      </header>

      <div className="settings-layout">
        <nav className="settings-navigation" aria-label="Settings sections">
          {SECTIONS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={section === item.id ? 'is-active' : ''}
              aria-current={section === item.id ? 'true' : undefined}
              aria-controls="settings-panel"
              onClick={() => selectSection(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="settings-content" ref={stageRef}>
          <div className="settings-turn" ref={trackRef}>
            <div
              className="settings-side settings-side--previous"
              ref={snapshotRef}
              inert
              aria-hidden="true"
            />
            <div className="settings-side settings-side--current" id="settings-panel">
              <div
                className="settings-scroll"
                key={section}
                ref={faceRef}
                tabIndex={0}
                role="region"
                aria-labelledby="settings-section-heading"
              >
                {content}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

export default SettingsWorkspace;
