import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { validDeviceMigrationChallenge } from '@parallax/shared';
import { deviceFingerprint, formatFingerprint } from '../../crypto/peerVerification.js';
import { deviceAuthorizationStatus, matchingLocalDevice } from '../../crypto/accountDeviceTrust.js';
import './EncryptionDevices.css';

function LocalFingerprint({ identity }) {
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
        if (active) setFeedback('Unable to calculate fingerprint.');
      });
    return () => {
      active = false;
    };
  }, [identity]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(fingerprint);
      setFeedback('Fingerprint copied.');
    } catch {
      setFeedback('Select and copy the fingerprint manually.');
    }
  }

  return (
    <div className="encryption-devices__fingerprint">
      <span>Your device fingerprint</span>
      <code>{fingerprint || 'Calculating…'}</code>
      <p>
        Compare this fingerprint directly with your other authorized device through a trusted
        channel.
      </p>
      <button type="button" disabled={!fingerprint} onClick={copy}>
        Copy fingerprint
      </button>
      {feedback && <p role="status">{feedback}</p>}
    </div>
  );
}

function readMigrationChallenge(value) {
  if (value.length > 2048) return null;
  try {
    const challenge = JSON.parse(value);
    return validDeviceMigrationChallenge(challenge) ? challenge : null;
  } catch {
    return null;
  }
}

function MigrationProof({ lease, username, onSessionInvalidated }) {
  const [opened, setOpened] = useState(false);
  const [raw, setRaw] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [signature, setSignature] = useState('');
  const [feedback, setFeedback] = useState('');
  const [busy, setBusy] = useState(false);
  const running = useRef(null);
  const challenge = readMigrationChallenge(raw);
  const matches =
    challenge?.username === username &&
    challenge?.accountId === lease.identity.accountId &&
    challenge?.deviceId === lease.identity.deviceId;
  useLayoutEffect(
    () => () => {
      running.current?.abort();
      running.current = null;
    },
    [lease],
  );

  async function submit(event) {
    event.preventDefault();
    if (!matches || confirmation !== 'MIGRATE' || running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setSignature('');
    setFeedback('');
    try {
      const proof = await lease.deviceTrust.signMigrationProof({
        challenge,
        username,
        confirmation,
        signal: controller.signal,
      });
      if (!controller.signal.aborted) {
        setSignature(proof);
        setFeedback(
          'Proof signed locally. Copy it into your migration terminal. No database changes have been made.',
        );
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
          onSessionInvalidated?.();
        setFeedback(error.message);
      }
    } finally {
      if (running.current === controller) {
        running.current = null;
        setBusy(false);
      }
    }
  }

  if (!opened)
    return (
      <button type="button" onClick={() => setOpened(true)}>
        Generate legacy migration proof
      </button>
    );
  return (
    <div className="encryption-devices__approval">
      <form onSubmit={submit}>
        <p>
          Run <code>npm run device-trust:migrate</code> in a separate local terminal to issue a
          challenge for this unlocked device. This signs a proof only; the terminal performs the
          migration after you stop the server.
        </p>
        <label htmlFor="migration-challenge">Migration challenge</label>
        <textarea
          id="migration-challenge"
          rows={4}
          value={raw}
          maxLength={2048}
          spellCheck={false}
          autoComplete="off"
          disabled={busy}
          onChange={(event) => {
            setRaw(event.target.value);
            setConfirmation('');
            setSignature('');
            setFeedback('');
          }}
          placeholder="Paste the complete JSON challenge from your terminal"
        />
        {raw && !matches && (
          <p role="alert" className="encryption-devices__retirement-warning">
            Invalid or expired challenge, or a different account/device.
          </p>
        )}
        {matches && (
          <div className="encryption-devices__notice">
            <strong>Review migration target</strong>
            <span>Database: {challenge.database}</span>
            <span>Account: {challenge.username}</span>
            <code className="encryption-devices__id">{challenge.deviceId}</code>
            <code className="encryption-devices__id">
              {challenge.fingerprint.match(/.{1,8}/g).join(' ')}
            </code>
            <p>
              Compare the fingerprint with yours above. This device will be the only initially
              authorized device. Other devices remain registered and can request approval later.
            </p>
          </div>
        )}
        <label htmlFor="migration-confirmation">Type MIGRATE to confirm</label>
        <input
          id="migration-confirmation"
          autoComplete="off"
          spellCheck={false}
          maxLength={7}
          value={confirmation}
          disabled={busy || !matches}
          onChange={(event) => {
            setConfirmation(event.target.value);
            setSignature('');
            setFeedback('');
          }}
        />
        <div className="encryption-devices__actions">
          <button
            type="submit"
            disabled={busy || !matches || confirmation !== 'MIGRATE' || Boolean(signature)}
          >
            Sign migration proof
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setOpened(false);
              setRaw('');
              setSignature('');
              setConfirmation('');
              setFeedback('');
            }}
          >
            Cancel
          </button>
        </div>
        {signature && (
          <>
            <label htmlFor="migration-signature">Signed proof (copy into terminal)</label>
            <textarea id="migration-signature" rows={2} readOnly value={signature} />
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(signature);
                  setFeedback(
                    'Proof copied. Stop all API servers before confirming migration in the terminal.',
                  );
                } catch {
                  setFeedback('Select and copy the proof manually.');
                }
              }}
            >
              Copy signed proof
            </button>
          </>
        )}
        {feedback && <p role="status">{feedback}</p>}
      </form>
    </div>
  );
}

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

function DeviceRow({
  device,
  trust,
  localDeviceId,
  canApprove,
  canRetire,
  busy,
  onApprove,
  onRetire,
}) {
  const [confirmation, setConfirmation] = useState('');
  const [mode, setMode] = useState(null);
  const status = deviceAuthorizationStatus(trust, device);
  return (
    <article className="encryption-devices__row">
      <div className="encryption-devices__row-header">
        <div>
          <strong>{device.deviceId === localDeviceId ? 'This device' : 'Encryption device'}</strong>
          <span>{dateFormat.format(new Date(device.createdAt))}</span>
        </div>
        <span
          className={
            'encryption-devices__status' + (status === 'Authorized' ? ' is-authorized' : '')
          }
        >
          {status}
        </span>
      </div>
      <code className="encryption-devices__id">{device.deviceId}</code>
      {(canApprove || canRetire) && (
        <div className="encryption-devices__approval">
          {!mode && (
            <div className="encryption-devices__actions">
              {canApprove && (
                <button type="button" disabled={busy} onClick={() => setMode('approve')}>
                  Review approval
                </button>
              )}
              {canRetire && (
                <button
                  type="button"
                  className="encryption-devices__danger"
                  disabled={busy}
                  onClick={() => setMode('retire')}
                >
                  Review retirement
                </button>
              )}
            </div>
          )}
          {((mode === 'approve' && canApprove) || (mode === 'retire' && canRetire)) && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                const value = confirmation;
                setConfirmation('');
                setMode(null);
                if (mode === 'retire') onRetire(device, value);
                else onApprove(device.deviceId, value);
              }}
            >
              {mode === 'retire' ? (
                <>
                  <p className="encryption-devices__retirement-warning">
                    Permanently retire the device identified above. It cannot register again and is
                    excluded from active-device lookups. Requests already in flight may finish. This
                    does not erase its local keys or history or reclaim a lifetime device slot.
                  </p>
                  {trust.rootDeviceId === device.deviceId && (
                    <p>
                      This device is the authorization root. Your currently authorized device will
                      become the new root.
                    </p>
                  )}
                  <label htmlFor={'trust-confirm-' + device.deviceId}>Type RETIRE to confirm</label>
                </>
              ) : (
                <>
                  <p>
                    Open the requesting device and compare its device ID. Enter its complete
                    fingerprint from that device, not from a message or an untrusted source.
                  </p>
                  <label htmlFor={'trust-confirm-' + device.deviceId}>
                    Requesting device fingerprint
                  </label>
                </>
              )}
              <input
                id={'trust-confirm-' + device.deviceId}
                autoComplete="off"
                autoCapitalize="characters"
                spellCheck={false}
                value={confirmation}
                maxLength={mode === 'retire' ? 6 : 128}
                disabled={busy}
                onChange={(event) => setConfirmation(event.target.value)}
              />
              <div className="encryption-devices__actions">
                <button
                  type="submit"
                  className={mode === 'retire' ? 'encryption-devices__danger' : undefined}
                  disabled={
                    busy ||
                    (mode === 'retire'
                      ? confirmation !== 'RETIRE'
                      : !/^[a-fA-F0-9]{64}$/.test(confirmation.replace(/[\s-]/g, '')))
                  }
                >
                  {mode === 'retire' ? 'Permanently retire' : 'Confirm and approve'}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setMode(null);
                    setConfirmation('');
                  }}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </article>
  );
}

export default function EncryptionDevices({
  username,
  lease,
  deviceTrust,
  onOpenChats,
  onSessionInvalidated,
}) {
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const operation = useRef(null);
  const { data, loading, error, refresh } = deviceTrust;
  const trust = data?.trust;
  const devices = data?.devices ?? [];
  const local = matchingLocalDevice(lease?.identity, devices);
  const localId = local?.deviceId;
  const authorized = Boolean(localId && trust?.authorized.includes(localId));
  const requested = Boolean(localId && trust?.requested.includes(localId));

  useLayoutEffect(
    () => () => {
      operation.current?.abort();
      operation.current = null;
    },
    [lease],
  );

  async function authorize(action, targetDeviceId, confirmation, targetKeys) {
    if (!lease?.deviceTrust || !local || operation.current || busy) return;
    const controller = new AbortController();
    operation.current = controller;
    setBusy(true);
    setFeedback(null);
    try {
      await lease.deviceTrust.authorize({
        action,
        targetDeviceId,
        confirmation,
        targetKeys,
        signal: controller.signal,
      });
      if (!controller.signal.aborted)
        setFeedback({
          error: false,
          text:
            action === 'request'
              ? 'Approval request submitted. Use an authorized device to approve it.'
              : action === 'retire'
                ? 'Device retired. Its registry slot and existing local data are preserved.'
                : 'Authorization confirmed.',
        });
    } catch (error) {
      if (!controller.signal.aborted) {
        if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
          onSessionInvalidated?.();
        setFeedback({
          error: true,
          text: error.message + ' The device list will reload to confirm the current state.',
        });
      }
    } finally {
      // A commit might have arrived at the server before a disconnect or
      // navigation. Never automatically retry a signed mutation.
      refresh();
      if (operation.current === controller) {
        operation.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <div className="encryption-devices">
      <div className="encryption-devices__toolbar">
        <span>
          {data
            ? devices.length + ' / 5 lifetime device registrations'
            : 'Account device authorization'}
        </span>
        <button
          type="button"
          disabled={busy || loading}
          onClick={() => {
            setFeedback(null);
            refresh();
          }}
        >
          Refresh
        </button>
      </div>
      {feedback && (
        <p
          className={feedback.error ? 'encryption-devices__error' : 'encryption-devices__notice'}
          role={feedback.error ? 'alert' : 'status'}
        >
          {feedback.text}
        </p>
      )}
      {loading && <p role="status">Checking device authorization…</p>}
      {error && (
        <p className="encryption-devices__error" role="alert">
          {error}
        </p>
      )}
      {data && (
        <>
          {trust.state === 'migration-required' && (
            <p className="encryption-devices__notice">
              Migration required. This account predates device authorization. Your existing keys,
              conversations and contact verification remain unchanged. No enrollment, approval or
              signed retirement is available until explicit migration. A local development migration
              command can establish the first authorized device.
            </p>
          )}
          {!lease && (
            <div className="encryption-devices__notice">
              <p>
                Unlock or initialize encryption in Chats to manage this browser’s authorization.
              </p>
              <button type="button" onClick={onOpenChats}>
                Go to Chats
              </button>
            </div>
          )}
          {lease && !local && (
            <p className="encryption-devices__error" role="alert">
              The unlocked browser identity does not match an active registered device.
              Authorization is blocked.
            </p>
          )}
          {local && (
            <div className="encryption-devices__local">
              <h3>This device</h3>
              <code className="encryption-devices__id">{localId}</code>
              <p>{deviceAuthorizationStatus(trust, local)}</p>
              <LocalFingerprint key={localId} identity={lease.identity} />
              {trust.state === 'migration-required' && import.meta.env.DEV && (
                <MigrationProof
                  lease={lease}
                  username={username}
                  onSessionInvalidated={onSessionInvalidated}
                />
              )}
              {trust.state === 'bootstrap-required' && (
                <>
                  <p>
                    Only the account’s original first registered device can enroll. Confirm only if
                    you control this account and this browser.
                  </p>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => authorize('bootstrap', localId)}
                  >
                    Authorize first device
                  </button>
                </>
              )}
              {trust.state === 'initialized' && !authorized && !requested && (
                <button type="button" disabled={busy} onClick={() => authorize('request', localId)}>
                  Request authorization
                </button>
              )}
              {requested && (
                <p>
                  Waiting for approval from an already authorized device. Refresh after approval.
                </p>
              )}
            </div>
          )}
          {devices.length > 0 ? (
            <div className="encryption-devices__list">
              <h3>Registered devices</h3>
              {devices.map((device) => (
                <DeviceRow
                  key={device.deviceId}
                  device={device}
                  trust={trust}
                  localDeviceId={localId}
                  canApprove={
                    authorized &&
                    device.status === 'pending' &&
                    trust.requested.includes(device.deviceId) &&
                    device.deviceId !== localId
                  }
                  canRetire={
                    authorized && device.status === 'pending' && device.deviceId !== localId
                  }
                  busy={busy}
                  onRetire={(target, confirmation) =>
                    authorize('retire', target.deviceId, confirmation, target.keys)
                  }
                  onApprove={(target, confirmation) => authorize('approve', target, confirmation)}
                />
              ))}
            </div>
          ) : (
            <p>No encryption devices registered yet.</p>
          )}
          <p className="encryption-devices__note">
            {trust.enforced
              ? 'Account-device authorization is enforced for delivery and key publication.'
              : 'Account-device message delivery enforcement is not enabled yet.'}{' '}
            Contact verification remains independent. Retire a device only from another authorized
            device. Authorizing a device does not transfer past messages or encryption keys.
          </p>
        </>
      )}
    </div>
  );
}
