import { useCallback, useEffect, useRef, useState } from 'react';

import {
  getMetadataKey,
  readCryptoIdentity,
  validateCryptoPassphrase,
} from '../../crypto/cryptoIdentity.js';

import { openCryptoStore } from '../../crypto/cryptoStore.js';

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

function CryptoStorePanel({
  account,
  sessionId,
  sessionRevision = 0,
  disabled = false,
  onSessionInvalidated,
}) {
  const accountId = account.id;

  const [localState, setLocalState] = useState(() => readIdentityState(accountId));

  const [phase, setPhase] = useState('locked');

  const [maintenance, setMaintenance] = useState(null);

  const [passphrase, setPassphrase] = useState('');

  const [confirmation, setConfirmation] = useState('');

  const [visible, setVisible] = useState(false);

  const [error, setError] = useState('');

  const leaseRef = useRef(null);

  const attemptRef = useRef(null);

  const closingRef = useRef(null);

  const identity = localState.identity;

  const isSetup = !identity;

  const unlocked = phase === 'unlocked' && Boolean(maintenance?.proofVerified);

  const pending = phase === 'opening';

  /* ========================================
     CRYPTO ENGINE CLEANUP
     ======================================== */

  const stopCrypto = useCallback((updateInterface = true) => {
    const attempt = attemptRef.current;

    attemptRef.current = null;

    attempt?.abort();

    const lease = leaseRef.current;

    leaseRef.current = null;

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
      setPhase('locked');

      setMaintenance(null);

      setPassphrase('');

      setConfirmation('');

      setVisible(false);
    }
  }, []);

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

  /* ========================================
     UNLOCK, REGISTER AND SYNCHRONIZE
     ======================================== */

  async function handleSubmit(event) {
    event.preventDefault();

    if (
      disabled ||
      pending ||
      unlocked ||
      localState.error ||
      attemptRef.current ||
      closingRef.current
    ) {
      return;
    }

    setError('');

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
          {unlocked
            ? 'Encryption unlocked'
            : localState.error
              ? 'Encryption unavailable'
              : isSetup
                ? 'Set up encryption'
                : 'Unlock encryption'}
        </h2>

        <p>
          {unlocked
            ? 'Your local cryptographic identity is registered and its key inventory is synchronized.'
            : isSetup
              ? 'Create a protected cryptographic identity for this browser.'
              : 'Unlock your existing cryptographic identity using your encryption passphrase.'}
        </p>
      </header>

      {localState.error ? (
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

          <Detail label="Cryptographic device">
            <code>{identity.deviceId}</code>
          </Detail>

          <Detail label="Local key storage">
            <strong>Unlocked</strong>
          </Detail>

          <Detail label="Server device registration">
            <strong>Registered — unverified</strong>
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
            <strong>Synchronized on unlock</strong>
          </Detail>

          <Detail label="Device trust">
            <strong>Pending authorization</strong>
          </Detail>

          <button type="button" className="crypto-store-panel__button" onClick={lockEncryption}>
            Lock encryption
          </button>
        </div>
      ) : (
        <form className="crypto-store-panel__form" onSubmit={handleSubmit} noValidate>
          <label htmlFor="crypto-passphrase">Encryption passphrase</label>

          <input
            id="crypto-passphrase"
            type={visible ? 'text' : 'password'}
            autoComplete={isSetup ? 'new-password' : 'current-password'}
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
                autoComplete="new-password"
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
              Use a separate passphrase from your account password. Recovery is not implemented yet.
              Losing this passphrase or browser storage may permanently prevent access to this
              identity.
            </p>
          )}

          <button
            type="submit"
            className="crypto-store-panel__button crypto-store-panel__button--primary"
            disabled={disabled || pending || !passphrase}
          >
            {pending
              ? 'Unlocking and synchronizing keys…'
              : isSetup
                ? 'Initialize encryption'
                : 'Unlock encryption'}
          </button>
        </form>
      )}

      {error && (
        <p className="crypto-store-panel__error" role="alert">
          {error}
        </p>
      )}

      <p className="crypto-store-panel__note">
        Device signing-key possession does not establish cryptographic trust. Encrypted messaging
        and device authorization are not available yet.
      </p>
    </section>
  );
}

export default CryptoStorePanel;
