import { useCallback, useEffect, useRef, useState } from 'react';

import {
  getMetadataKey,
  readCryptoIdentity,
  validateCryptoPassphrase,
} from '../../crypto/cryptoIdentity.js';

import { openCryptoStore } from '../../crypto/cryptoStore.js';
import { retireLocalCryptoIdentity } from '../../crypto/cryptoReplacement.js';
import { deviceFingerprint, formatFingerprint } from '../../crypto/peerVerification.js';
import {
  deviceAuthorizationStatus,
  matchingRegisteredDevice,
} from '../../crypto/accountDeviceTrust.js';

import './CryptoStorePanel.css';

function readIdentityState(accountId) {
  try {
    return {
      identity: readCryptoIdentity(accountId),

      error: '',
    };
  } catch {
    return {
      identity: null,

      error:
        'Unable to read your local encryption identity. Existing keys will not be automatically replaced.',
    };
  }
}

function CryptoIcon({ unlocked }) {
  return (
    <svg
      width="36"
      height="36"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="5" y="10" width="14" height="11" rx="2" />

      {unlocked ? <path d="M8 10V7a4 4 0 0 1 8 0" /> : <path d="M8 10V7a4 4 0 0 1 8 0v3" />}

      <path d="M12 14v3" />
    </svg>
  );
}

function Detail({ label, children }) {
  return (
    <div>
      <span>{label}</span>

      {children}
    </div>
  );
}

function getFallbackLabel(inventory) {
  if (inventory.fallbackKeyId === null) {
    return 'Not available';
  }

  return inventory.fallbackUsed ? 'Used — rotation pending' : 'Available';
}

function OwnFingerprint({ identity }) {
  const [fingerprint, setFingerprint] = useState('');
  const [feedback, setFeedback] = useState('');
  useEffect(() => {
    let active = true;
    deviceFingerprint({
      accountId: identity.accountId,
      deviceId: identity.deviceId,
      signingKey: identity.keys.ed25519,
      agreementKey: identity.keys.curve25519,
    })
      .then((value) => {
        if (active) setFingerprint(formatFingerprint(value));
      })
      .catch(() => {
        if (active) setFeedback('Fingerprint unavailable.');
      });
    return () => {
      active = false;
    };
  }, [identity]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(fingerprint);
      setFeedback('Copied');
    } catch {
      setFeedback('Select and copy the fingerprint manually.');
    }
  }
  return (
    <details className="crypto-store-panel__diagnostics">
      <summary>My device fingerprint</summary>
      <div className="crypto-store-panel__diagnostic-body">
        <p className="crypto-store-panel__note">
          Share this fingerprint directly with your contact through a trusted channel.
        </p>
        <span>Device ID</span>
        <code>{identity.deviceId}</code>
        <span>Fingerprint</span>
        <code className="crypto-store-panel__fingerprint">{fingerprint || 'Calculating…'}</code>
        <button
          type="button"
          className="crypto-store-panel__button"
          onClick={copy}
          disabled={!fingerprint}
        >
          Copy fingerprint
        </button>
        {feedback && <span role="status">{feedback}</span>}
      </div>
    </details>
  );
}

function LostDeviceForm({ account, pending, onRetire }) {
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');

  function submit(event) {
    event.preventDefault();
    if (pending || !password || confirmation !== 'RETIRE') return;
    const submittedPassword = password;
    setPassword('');
    setConfirmation('');
    void onRetire(submittedPassword);
  }

  return (
    <details className="crypto-store-panel__recovery">
      <summary>Forgot encryption passphrase?</summary>
      <p>
        Recovery is unavailable. A replacement device uses new keys. Retiring this device is
        permanent; the old encrypted browser store will be preserved, but its contents cannot be
        unlocked without the old passphrase.
      </p>
      <p>
        Use this action only for the inaccessible device. During development, retired devices still
        occupy one of the five device slots. Your account and conversations are retained.
      </p>
      <form className="crypto-store-panel__form" onSubmit={submit} autoComplete="off" noValidate>
        <label htmlFor="crypto-retire-username">Account</label>
        <input
          id="crypto-retire-username"
          name="username"
          autoComplete="username"
          value={account.username}
          readOnly
        />
        <label htmlFor="crypto-retire-password">Account password (not encryption passphrase)</label>
        <input
          id="crypto-retire-password"
          name="password"
          type="password"
          autoComplete="current-password"
          value={password}
          disabled={pending}
          onChange={(event) => setPassword(event.target.value)}
        />
        <label htmlFor="crypto-retire-confirmation">Type RETIRE to confirm</label>
        <input
          id="crypto-retire-confirmation"
          autoComplete="off"
          value={confirmation}
          disabled={pending}
          onChange={(event) => setConfirmation(event.target.value)}
        />
        <button
          type="submit"
          className="crypto-store-panel__button crypto-store-panel__retire"
          disabled={pending || !password || confirmation !== 'RETIRE'}
        >
          {pending ? 'Retiring device…' : 'Retire this encryption device'}
        </button>
      </form>
    </details>
  );
}

function CryptoStorePanel({
  account,
  sessionId,
  sessionRevision = 0,
  disabled = false,
  onSessionInvalidated,
  onLeaseChange,
  deviceTrust,
}) {
  const accountId = account.id;

  const [localState, setLocalState] = useState(() => readIdentityState(accountId));

  const [phase, setPhase] = useState('locked');

  const [maintenance, setMaintenance] = useState(null);

  const [passphrase, setPassphrase] = useState('');

  const [confirmation, setConfirmation] = useState('');

  const [visible, setVisible] = useState(false);

  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const leaseRef = useRef(null);

  const attemptRef = useRef(null);

  const closingRef = useRef(null);

  const identity = localState.identity;

  const isSetup = !identity;

  const pending = phase === 'opening' || phase === 'retiring';
  const trust = deviceTrust?.data?.trust;
  const registeredDevice = matchingRegisteredDevice(identity, deviceTrust?.data?.devices ?? []);
  const signedRetired = trust?.state === 'initialized' && registeredDevice?.status === 'retired';
  const retired = signedRetired || phase === 'retired';
  const unlocked = !retired && phase === 'unlocked' && Boolean(maintenance?.proofVerified);
  const proofOnly = maintenance?.publicationAllowed === false;
  const enforced =
    maintenance?.enforced === true || trust?.enforced === true || deviceTrust?.enforced === true;
  const authorized =
    registeredDevice?.status === 'pending' && trust?.authorized.includes(registeredDevice.deviceId);
  const authorizationLabel = deviceTrust?.loading
    ? 'Checking authorization…'
    : registeredDevice
      ? deviceAuthorizationStatus(trust, registeredDevice)
      : 'Authorization unavailable';

  /* ========================================
     CRYPTO ENGINE CLEANUP
     ======================================== */

  const stopCrypto = useCallback(
    (updateInterface = true) => {
      const attempt = attemptRef.current;

      attemptRef.current = null;

      attempt?.abort();

      const lease = leaseRef.current;

      leaseRef.current = null;
      onLeaseChange?.(null);

      if (lease) {
        const closing = lease.close();

        closingRef.current = closing;

        void closing
          .catch(() => {
            if (updateInterface) {
              setError('Encryption cleanup failed. Reload this tab before unlocking again.');
            }
          })
          .finally(() => {
            if (closingRef.current === closing) {
              closingRef.current = null;
            }
          });
      }

      if (updateInterface) {
        setNotice('');
        setPhase('locked');

        setMaintenance(null);

        setPassphrase('');

        setConfirmation('');

        setVisible(false);
      }
    },
    [onLeaseChange],
  );

  /* ========================================
     PAGE AND SESSION LIFECYCLE
     ======================================== */

  useEffect(() => {
    function handlePageHide() {
      stopCrypto();
    }

    function handleStorage(event) {
      if (event.key === getMetadataKey(accountId) || event.key === null) {
        stopCrypto();

        setLocalState(readIdentityState(accountId));
      }
    }

    window.addEventListener('pagehide', handlePageHide);

    window.addEventListener('storage', handleStorage);

    return () => {
      window.removeEventListener('pagehide', handlePageHide);

      window.removeEventListener('storage', handleStorage);

      stopCrypto(false);
    };
  }, [accountId, stopCrypto]);

  useEffect(() => {
    stopCrypto();

    setLocalState(readIdentityState(accountId));
  }, [accountId, disabled, sessionId, sessionRevision, stopCrypto]);

  useEffect(() => {
    if (signedRetired && phase !== 'retired') {
      stopCrypto();
      setPhase('retired');
    }
  }, [signedRetired, phase, stopCrypto]);

  /* ========================================
     UNLOCK, REGISTER AND SYNCHRONIZE
     ======================================== */

  async function handleSubmit(event) {
    event.preventDefault();

    if (
      disabled ||
      pending ||
      retired ||
      unlocked ||
      localState.error ||
      attemptRef.current ||
      closingRef.current
    ) {
      return;
    }

    setError('');
    setNotice('');

    try {
      validateCryptoPassphrase(passphrase);

      if (isSetup && passphrase !== confirmation) {
        throw new Error('Encryption passphrases do not match.');
      }
    } catch (validationError) {
      setError(validationError.message);

      return;
    }

    const controller = new AbortController();

    attemptRef.current = controller;

    setPhase('opening');

    let submittedPassphrase = passphrase;

    setPassphrase('');
    setConfirmation('');
    setVisible(false);

    try {
      const opening = openCryptoStore({
        accountId,

        sessionId,

        passphrase: submittedPassphrase,

        mode: isSetup ? 'setup' : 'unlock',

        signal: controller.signal,
      });

      submittedPassphrase = '';

      const lease = await opening;

      if (controller.signal.aborted || attemptRef.current !== controller) {
        await lease.close();

        return;
      }

      leaseRef.current = lease;
      onLeaseChange?.(lease);

      setLocalState({
        identity: lease.identity,

        error: '',
      });

      setMaintenance(lease.maintenance);

      setPhase('unlocked');
    } catch (requestError) {
      if (controller.signal.aborted || attemptRef.current !== controller) {
        return;
      }

      setError(requestError.message || 'Encryption could not be unlocked.');

      setLocalState(readIdentityState(accountId));

      setMaintenance(null);

      setPhase('locked');

      if (
        requestError.code === 'SESSION_CHANGED' ||
        requestError.code === 'AUTHENTICATION_REQUIRED'
      ) {
        onSessionInvalidated?.();
      }
    } finally {
      submittedPassphrase = '';

      if (attemptRef.current === controller) {
        attemptRef.current = null;

        setPassphrase('');

        setConfirmation('');

        setVisible(false);
      }
    }
  }

  async function handleRetire(password) {
    if (
      disabled ||
      pending ||
      unlocked ||
      enforced ||
      trust?.state !== 'migration-required' ||
      !identity ||
      localState.error ||
      attemptRef.current ||
      closingRef.current
    )
      return;

    const controller = new AbortController();
    attemptRef.current = controller;
    setError('');
    setNotice('');
    setPhase('retiring');
    setPassphrase('');
    setConfirmation('');
    setVisible(false);

    try {
      const retirement = retireLocalCryptoIdentity({
        accountId,
        sessionId,
        deviceId: identity.deviceId,
        password,
        signal: controller.signal,
      });
      password = '';
      await retirement;
      deviceTrust?.refresh();
      if (controller.signal.aborted || attemptRef.current !== controller) return;
      setLocalState(readIdentityState(accountId));
      setNotice(
        'The inaccessible device was retired. Set up encryption here using the passphrase you use on your other device, or continue using that device.',
      );
    } catch (requestError) {
      if (controller.signal.aborted || attemptRef.current !== controller) return;
      setError(
        requestError.message ||
          'Device retirement failed. Your original storage has been preserved.',
      );
      if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(requestError.code))
        onSessionInvalidated?.();
    } finally {
      password = '';
      if (attemptRef.current === controller) {
        attemptRef.current = null;
        setPhase('locked');
      }
    }
  }

  function lockEncryption() {
    setError('');

    stopCrypto();
  }

  function refreshIdentity() {
    stopCrypto();

    setError('');

    setLocalState(readIdentityState(accountId));
  }

  /* ========================================
     INTERFACE
     ======================================== */

  return (
    <section
      className="crypto-store-panel"
      aria-labelledby="crypto-store-heading"
      aria-busy={pending}
    >
      <div className="crypto-store-panel__icon">
        <CryptoIcon unlocked={unlocked} />
      </div>

      <header className="crypto-store-panel__header">
        <h2 id="crypto-store-heading">
          {retired
            ? 'Encryption device retired'
            : unlocked
              ? 'Encryption unlocked'
              : localState.error
                ? 'Encryption unavailable'
                : isSetup
                  ? 'Set up encryption'
                  : 'Unlock encryption'}
        </h2>

        <p>
          {retired
            ? 'This browser’s encryption identity was permanently retired. Continue using an authorized device.'
            : unlocked
              ? proofOnly
                ? 'Your device identity is unlocked. Key publication is paused until authorization.'
                : 'Your local cryptographic identity is registered and its key inventory is synchronized.'
              : isSetup
                ? 'Set up encryption for this browser. You can use the same encryption passphrase on all your devices.'
                : 'Enter the encryption passphrase you previously set up in this browser.'}
        </p>
      </header>

      {retired ? (
        <div className="crypto-store-panel__details">
          <Detail label="Device trust">
            <strong>Retired</strong>
          </Detail>
          <p className="crypto-store-panel__note">
            Local encrypted storage has not been erased. Automatic replacement and history recovery
            are not available. Preserve this browser’s data.
          </p>
        </div>
      ) : localState.error ? (
        <div className="crypto-store-panel__form">
          <p className="crypto-store-panel__error" role="alert">
            {localState.error}
          </p>

          <button type="button" className="crypto-store-panel__button" onClick={refreshIdentity}>
            Check local identity again
          </button>
        </div>
      ) : unlocked ? (
        <div className="crypto-store-panel__details">
          <Detail label="Account">
            <strong>{account.username}</strong>
          </Detail>

          <Detail label="Local key storage">
            <strong>Unlocked</strong>
          </Detail>

          <Detail label="Device trust">
            <strong>{authorizationLabel}</strong>
          </Detail>

          {enforced && (
            <p className="crypto-store-panel__note">
              {!authorized
                ? 'Messaging is blocked until this device is authorized in Settings → Encryption devices.'
                : proofOnly
                  ? 'Authorization confirmed. Lock and unlock encryption again to synchronize keys and enable messaging.'
                  : 'Account-device authorization is enforced.'}
            </p>
          )}
          <OwnFingerprint key={identity.deviceId} identity={identity} />
          <details className="crypto-store-panel__diagnostics">
            <summary>View local device details</summary>

            <div className="crypto-store-panel__diagnostic-body">
              <Detail label="Cryptographic device">
                <code>{identity.deviceId}</code>
              </Detail>

              <Detail label="Public signing key">
                <code>{identity.keys.ed25519}</code>
              </Detail>

              <Detail label="Server device registration">
                <strong>Registered</strong>
              </Detail>

              <Detail label="Device signing-key possession">
                <strong>Confirmed</strong>
              </Detail>

              <Detail label="Available signed one-time keys">
                <strong>{maintenance.inventory.availableOneTimeKeys}</strong>
              </Detail>

              <Detail label="Fallback key">
                <strong>{getFallbackLabel(maintenance.inventory)}</strong>
              </Detail>

              <Detail label="Key inventory">
                <strong>
                  {proofOnly ? 'Read-only possession proof' : 'Synchronized on unlock'}
                </strong>
              </Detail>
            </div>
          </details>

          <button type="button" className="crypto-store-panel__button" onClick={lockEncryption}>
            Lock encryption
          </button>
        </div>
      ) : (
        <form
          className="crypto-store-panel__form"
          onSubmit={handleSubmit}
          autoComplete="off"
          noValidate
        >
          <label htmlFor="crypto-passphrase">Encryption passphrase</label>

          <input
            id="crypto-passphrase"
            type={visible ? 'text' : 'password'}
            name="parallax-encryption-passphrase"
            autoComplete="off"
            value={passphrase}
            placeholder="Minimum 15 characters"
            disabled={disabled || pending}
            onChange={(event) => {
              setPassphrase(event.target.value);

              setError('');
            }}
          />

          {isSetup && (
            <>
              <label htmlFor="crypto-confirmation">Confirm encryption passphrase</label>

              <input
                id="crypto-confirmation"
                type={visible ? 'text' : 'password'}
                name="parallax-encryption-confirmation"
                autoComplete="off"
                value={confirmation}
                disabled={disabled || pending}
                onChange={(event) => {
                  setConfirmation(event.target.value);

                  setError('');
                }}
              />
            </>
          )}

          <label className="crypto-store-panel__visibility">
            <input
              type="checkbox"
              checked={visible}
              disabled={disabled || pending}
              onChange={(event) => setVisible(event.target.checked)}
            />
            Show passphrase
          </label>

          {isSetup && (
            <p className="crypto-store-panel__warning">
              Use one strong encryption passphrase per account across your devices, separate from
              your account password. Each browser keeps its own protected keys. Recovery is not
              implemented yet.
            </p>
          )}

          <p className="crypto-store-panel__note">
            If your browser offers to update a saved account password, decline that prompt. The
            encryption passphrase is separate.
          </p>

          <button
            type="submit"
            className="crypto-store-panel__button crypto-store-panel__button--primary"
            disabled={disabled || pending || !passphrase}
          >
            {phase === 'retiring'
              ? 'Retiring device…'
              : pending
                ? 'Unlocking and synchronizing keys…'
                : isSetup
                  ? 'Initialize encryption'
                  : 'Unlock encryption'}
          </button>
        </form>
      )}

      {!retired &&
        !isSetup &&
        !unlocked &&
        !localState.error &&
        !enforced &&
        trust?.state === 'migration-required' && (
          <LostDeviceForm
            key={`${accountId}:${sessionId}:${sessionRevision}`}
            account={account}
            pending={disabled || pending}
            onRetire={handleRetire}
          />
        )}

      {!retired &&
        !isSetup &&
        !unlocked &&
        !localState.error &&
        (enforced || trust?.state !== 'migration-required') && (
          <p className="crypto-store-panel__note">
            {enforced && trust?.state === 'migration-required'
              ? 'Password-only retirement is disabled. This legacy account requires explicit migration. Preserve this browser’s encryption storage.'
              : trust
                ? 'Use another authorized encryption device to retire an inaccessible device. Preserve this browser’s encryption storage.'
                : 'Device authorization status is unavailable. Refresh before attempting any recovery.'}
          </p>
        )}

      {notice && (
        <p className="crypto-store-panel__notice" role="status">
          {notice}
        </p>
      )}

      {error && (
        <p className="crypto-store-panel__error" role="alert">
          {error}
        </p>
      )}

      <p className="crypto-store-panel__note">
        Verify each contact device independently. Message delivery is restricted to verified
        devices. Manage your own devices in Settings → Encryption devices.
      </p>
    </section>
  );
}

export default CryptoStorePanel;
