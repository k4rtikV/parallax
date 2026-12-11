import { useState } from 'react';

import { summarizeAttachments } from '../../utils/attachmentIndex.js';

import { formatFileSize } from '../../utils/messageUtils.js';

import './SettingsWorkspace.css';

const SECTIONS = [
  { id: 'account', label: 'Account' },
  { id: 'security', label: 'Privacy & security' },
  { id: 'devices', label: 'Devices' },
  { id: 'storage', label: 'Storage' },
  { id: 'appearance', label: 'Appearance' },
  { id: 'motion', label: 'Motion' },
  { id: 'about', label: 'About' },
];

/* ========================================
   REUSABLE SETTINGS COMPONENTS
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

function SettingsNote({ children }) {
  return <p className="settings-note">{children}</p>;
}

/* ========================================
   ACCOUNT
   ======================================== */

function AccountSettings({ account }) {
  return (
    <SettingsSection title="Account" description="Manage your Parallax identity.">
      <div className="settings-profile">
        <div className="settings-profile__avatar" aria-hidden="true">
          {account.initial}
        </div>

        <div className="settings-profile__identity">
          <strong>{account.username}</strong>
          <span>Development preview account</span>
        </div>
      </div>

      <SettingsRow
        title="Username"
        description="Your unique Parallax identity, beginning with an underscore."
      >
        <span className="settings-value">{account.username}</span>
      </SettingsRow>

      <SettingsRow
        title="Recovery email"
        description="An optional verified email for account recovery."
      >
        <Availability>Not connected</Availability>
      </SettingsRow>

      <SettingsRow
        title="Change password"
        description="Manage your account authentication credentials."
      >
        <Availability />
      </SettingsRow>

      <SettingsRow
        title="Delete account"
        description="Account deletion and its associated data-retention policy."
      >
        <Availability />
      </SettingsRow>

      <SettingsNote>
        Account management will become available after authentication is connected.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   PRIVACY AND SECURITY
   ======================================== */

function SecuritySettings() {
  return (
    <SettingsSection
      title="Privacy & security"
      description="Manage the security of your conversations and identity."
    >
      <SettingsRow
        title="End-to-end encryption"
        description="The planned encryption layer for messages and attachments."
      >
        <Availability>Not implemented</Availability>
      </SettingsRow>

      <SettingsRow
        title="Identity verification"
        description="Verify another user's cryptographic identity."
      >
        <Availability />
      </SettingsRow>

      <SettingsRow
        title="Encryption keys"
        description="Manage device keys and future recovery options."
      >
        <Availability />
      </SettingsRow>

      <SettingsRow
        title="User discovery"
        description="Find other users by their exact, case-insensitive username."
      >
        <span className="settings-value">Exact match</span>
      </SettingsRow>

      <SettingsRow
        title="Local message storage"
        description="The current development preview keeps messages in memory only."
      >
        <span className="settings-value">Session only</span>
      </SettingsRow>

      <SettingsNote>
        Encryption and identity verification are planned features. This preview does not provide
        secure message delivery.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   DEVICES
   ======================================== */

function DeviceSettings() {
  return (
    <SettingsSection title="Devices" description="Review devices and authenticated sessions.">
      <SettingsRow
        title="Current session"
        description="This browser is running the local development preview."
      >
        <Availability>Unauthenticated</Availability>
      </SettingsRow>

      <SettingsRow
        title="Active sessions"
        description="View browsers and devices signed into your account."
      >
        <Availability />
      </SettingsRow>

      <SettingsRow
        title="Device verification"
        description="Verify devices and their cryptographic identities."
      >
        <Availability />
      </SettingsRow>

      <SettingsRow title="Session revocation" description="Remotely revoke authenticated sessions.">
        <Availability />
      </SettingsRow>

      <SettingsNote>Device and session management require backend authentication.</SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   STORAGE
   ======================================== */

function StorageSettings({ attachments }) {
  const uploaded = attachments.filter((file) => file.direction === 'uploaded');

  const received = attachments.filter((file) => file.direction === 'received');

  const uploadedSummary = summarizeAttachments(uploaded);

  const receivedSummary = summarizeAttachments(received);

  return (
    <SettingsSection
      title="Storage"
      description="Review attachments and Parallax's planned storage policies."
    >
      <div className="settings-storage-summary">
        <div>
          <span>Uploaded attachment references</span>

          <strong>{formatFileSize(uploadedSummary.bytes)}</strong>

          <small>{uploadedSummary.count} files</small>
        </div>

        <div>
          <span>Received attachment references</span>

          <strong>{formatFileSize(receivedSummary.bytes)}</strong>

          <small>{receivedSummary.count} files</small>
        </div>
      </div>

      <SettingsRow
        title="Personal storage quota"
        description="Planned maximum stored attachment allocation per uploader."
      >
        <span className="settings-value">250 MB</span>
      </SettingsRow>

      <SettingsRow
        title="Maximum attachment size"
        description="Maximum original file size before encryption overhead."
      >
        <span className="settings-value">50 MB</span>
      </SettingsRow>

      <SettingsRow
        title="Conditional cleanup"
        description="Attachments become eligible for storage-pressure cleanup after 30 days."
      >
        <span className="settings-value">30 days</span>
      </SettingsRow>

      <SettingsRow
        title="Message history"
        description="Text messages are not automatically deleted by the attachment cleanup policy."
      >
        <span className="settings-value">Retained</span>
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
          from automatic cleanup. Attachments do not expire solely because they reach 30 days of
          age.
        </p>

        <p>
          Uploads may resume only when storage and operation-quota checks permit them. These
          safeguards are not active yet.
        </p>
      </details>

      <SettingsNote>
        These statistics represent attachment references in preview messages, not actual cloud
        storage consumption. Storage policies will be enforced by the backend.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   APPEARANCE
   ======================================== */

function AppearanceSettings() {
  return (
    <SettingsSection title="Appearance" description="Parallax's visual identity.">
      <SettingsRow title="Theme" description="Near-black surfaces with lavender accents.">
        <span className="settings-value">Graphite / Lavender</span>
      </SettingsRow>

      <div className="settings-palette">
        <div>
          <span className="settings-swatch settings-swatch--background" />
          <strong>Background</strong>
          <small>#09090C</small>
        </div>

        <div>
          <span className="settings-swatch settings-swatch--surface" />
          <strong>Surface</strong>
          <small>#111116</small>
        </div>

        <div>
          <span className="settings-swatch settings-swatch--accent" />
          <strong>Accent</strong>
          <small>#A99BFA</small>
        </div>

        <div>
          <span className="settings-swatch settings-swatch--text" />
          <strong>Text</strong>
          <small>#EEEEEF</small>
        </div>
      </div>

      <SettingsNote>Parallax currently uses one consistent dark theme.</SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   MOTION PREFERENCES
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
        <span className="settings-value">
          {systemReducedMotion ? 'Reduced motion' : 'Standard motion'}
        </span>
      </SettingsRow>

      <SettingsRow title="Effective application motion">
        <span className="settings-value">{motionEnabled ? 'Enabled' : 'Disabled'}</span>
      </SettingsRow>

      <SettingsNote>
        Your preference takes effect immediately. Navigation and application functionality remain
        available with animations disabled. This preview preference resets on refresh.
      </SettingsNote>
    </SettingsSection>
  );
}

/* ========================================
   ABOUT
   ======================================== */

function AboutSettings({ version }) {
  return (
    <SettingsSection title="About Parallax" description="Application information.">
      <SettingsRow title="Application version">
        <span className="settings-value">v{version}</span>
      </SettingsRow>

      <SettingsRow title="Environment">
        <span className="settings-value">Development preview</span>
      </SettingsRow>

      <SettingsRow title="Backend connection">
        <Availability>Not connected</Availability>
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
}) {
  const [section, setSection] = useState('account');

  let content;

  switch (section) {
    case 'security':
      content = <SecuritySettings />;
      break;

    case 'devices':
      content = <DeviceSettings />;
      break;

    case 'storage':
      content = <StorageSettings attachments={attachments} />;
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
      content = <AboutSettings version={version} />;
      break;

    default:
      content = <AccountSettings account={account} />;
  }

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
              onClick={() => setSection(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="settings-content">{content}</div>
      </div>
    </section>
  );
}

export default SettingsWorkspace;
