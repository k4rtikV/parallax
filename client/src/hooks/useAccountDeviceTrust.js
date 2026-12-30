import { useCallback, useEffect, useRef, useState } from 'react';
import { readAccountDeviceTrust } from '../crypto/accountDeviceTrust.js';

export default function useAccountDeviceTrust({
  accountId,
  sessionId,
  sessionRevision,
  lease,
  enabled,
  page,
  onSessionInvalidated,
}) {
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState(null);
  const invalidated = useRef(onSessionInvalidated);
  useEffect(() => {
    invalidated.current = onSessionInvalidated;
  }, [onSessionInvalidated]);
  const refresh = useCallback(() => setRevision((value) => value + 1), []);
  useEffect(() => {
    if (!enabled) return;
    window.addEventListener('focus', refresh);
    return () => window.removeEventListener('focus', refresh);
  }, [enabled, refresh]);
  const scope = accountId + ':' + sessionId + ':' + sessionRevision;

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    readAccountDeviceTrust({ accountId, sessionId, signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted)
          setResult({ scope, lease, revision, page, data, error: '' });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        if (['SESSION_CHANGED', 'AUTHENTICATION_REQUIRED'].includes(error.code))
          invalidated.current?.();
        setResult({ scope, lease, revision, page, data: null, error: error.message });
      });
    return () => controller.abort();
  }, [enabled, accountId, sessionId, scope, lease, revision, page]);

  const current =
    enabled &&
    result?.scope === scope &&
    result.lease === lease &&
    result.revision === revision &&
    result.page === page
      ? result
      : null;
  const enforced = Boolean(
    lease?.maintenance?.enforced || (result?.scope === scope && result?.data?.trust?.enforced),
  );
  useEffect(() => {
    if (!enabled || !lease || !enforced) return;
    const timer = setInterval(refresh, 60000);
    return () => clearInterval(timer);
  }, [enabled, lease, enforced, refresh]);
  const retained =
    enabled && enforced && result?.scope === scope && result?.lease === lease ? result.data : null;
  return {
    enforced,
    data: current?.data ?? retained ?? null,
    error: current?.error ?? '',
    loading: enabled && !current,
    refresh,
  };
}
