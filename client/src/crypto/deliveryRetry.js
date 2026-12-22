export const MAX_AUTO_RETRIES = 3;
const DELAYS = [5000, 15000, 45000];
const MIN_RATE_LIMIT_DELAY = 60000;
const MAX_RETRY_AFTER = 24 * 60 * 60 * 1000;

export function transientDeliveryError(error) {
  if (!error) return false;
  return (
    (error.code === 'NETWORK_ERROR' && error.status === 0) ||
    (error.code === 'DATABASE_UNAVAILABLE' && error.status === 503) ||
    (error.code === 'CONVERSATION_RATE_LIMITED' && error.status === 429) ||
    (error.code === 'RATE_LIMITED' && error.status === 429) ||
    (error.code === 'REQUEST_FAILED' && [502, 503, 504].includes(error.status))
  );
}

export function deliveryDelay(error, attempt) {
  const base = DELAYS[Math.min(Math.max(attempt, 0), DELAYS.length - 1)];
  const hinted =
    Number.isFinite(error?.retryAfterMs) && error.retryAfterMs >= 0
      ? Math.min(error.retryAfterMs, MAX_RETRY_AFTER)
      : 0;
  return Math.max(base, error?.status === 429 ? MIN_RATE_LIMIT_DELAY : 0, hinted);
}

export function retryState(row) {
  const value = row?.deliveryRetry;
  if (
    !value ||
    !Number.isSafeInteger(value.attempts) ||
    value.attempts < 0 ||
    value.attempts > MAX_AUTO_RETRIES ||
    (value.nextAt !== null && (!Number.isSafeInteger(value.nextAt) || value.nextAt < 0))
  )
    return { attempts: 0, nextAt: null };
  return {
    attempts: value.attempts,
    nextAt: value.attempts < MAX_AUTO_RETRIES ? value.nextAt : null,
  };
}

export function retryAfterFailure(row, error, now, aborted = false) {
  const { attempts } = retryState(row);
  const nextAt =
    !aborted && attempts < MAX_AUTO_RETRIES && transientDeliveryError(error)
      ? now + deliveryDelay(error, attempts)
      : null;
  return { attempts, nextAt };
}

export function claimRetry(row, automatic, now) {
  const { attempts, nextAt } = retryState(row);
  if (automatic && (nextAt === null || nextAt > now || attempts >= MAX_AUTO_RETRIES)) return null;
  // Persist this claim before work. An interrupted attempt never grants a new budget.
  return { attempts: automatic ? attempts + 1 : 0, nextAt: null };
}
