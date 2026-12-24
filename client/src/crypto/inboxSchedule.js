export const FALLBACK_POLL_MS = 4000;
export const LIVE_POLL_MS = 30000;
export const MIN_SYNC_INTERVAL_MS = 2000;

// Keep durable retry deadlines independent of the slower live safety poll.
export function inboxDelay({ live, rows, now = Date.now() }) {
  const base = live && !rows.some((row) => row.status === 'receiving')
    ? LIVE_POLL_MS
    : FALLBACK_POLL_MS;
  const pending = rows.find((row) => row.status === 'pending');
  if (!Number.isSafeInteger(pending?.retryAt)) return base;
  return Math.min(base, Math.max(MIN_SYNC_INTERVAL_MS, pending.retryAt - now));
}

// Incoming hints must not bypass a retry-after window or create a request storm.
export function inboxWakeDelay({ lastStarted, blockedUntil, now = Date.now() }) {
  return Math.max(0, lastStarted + MIN_SYNC_INTERVAL_MS - now, blockedUntil - now);
}
