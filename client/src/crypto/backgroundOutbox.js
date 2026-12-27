import { deliveryDelay, transientDeliveryError } from './deliveryRetry.js';

export const OUTBOX_STEP_MS = 4000;
export const OUTBOX_IDLE_MS = 30000;

// One lease-scoped scheduler. Reads local encrypted history in bounded pages,
// then delegates each eligible send to the existing durable retry operation.
export function startBackgroundOutbox({
  messages,
  channel,
  getForeground,
  onError,
  onScanError = () => {},
  online = () => navigator.onLine !== false,
  now = Date.now,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
}) {
  const controller = new AbortController();
  const { signal } = controller;
  let timer;
  let scheduledAt = Infinity;
  let running = false;
  let lastStarted = -Infinity;
  let blockedUntil = 0;
  let wakeRequested = false;
  let cursor = null;
  let queue = [];
  let nextDue = Infinity;
  let scanUnavailable = false;
  let failures = 0;

  function schedule(delay) {
    clearTimer(timer);
    scheduledAt = Infinity;
    if (signal.aborted || !online()) return;
    const wait = Math.max(delay, lastStarted + OUTBOX_STEP_MS - now(), blockedUntil - now());
    scheduledAt = now() + wait;
    timer = setTimer(() => void tick(), wait);
  }

  function wake() {
    if (signal.aborted || !online()) return;
    wakeRequested = true;
    if (!running && Math.max(now(), lastStarted + OUTBOX_STEP_MS, blockedUntil) < scheduledAt)
      schedule(0);
  }

  function foregroundBlocks() {
    return getForeground().paused || channel.foregroundBusy() || messages.busy();
  }

  async function tick() {
    scheduledAt = Infinity;
    if (signal.aborted || !online()) return;
    if (foregroundBlocks()) {
      schedule(OUTBOX_STEP_MS);
      return;
    }
    running = true;
    wakeRequested = false;
    lastStarted = now();
    let delay = OUTBOX_IDLE_MS;
    try {
      if (!queue.length) {
        if (cursor === null) {
          nextDue = Infinity;
          scanUnavailable = false;
        }
        const page = await messages.pendingOutbound({ after: cursor, signal });
        signal.throwIfAborted();
        cursor = page.nextCursor;
        queue = [...page.pending];
        scanUnavailable ||= page.unavailable === true;
      }
      while (queue.length) {
        const item = queue[0];
        if (item.conversation.id === getForeground().activeId) {
          queue.shift();
          continue;
        }
        if (item.retryAt > now()) {
          nextDue = Math.min(nextDue, item.retryAt);
          queue.shift();
          continue;
        }
        if (foregroundBlocks() || !online()) break;
        queue.shift();
        try {
          // retry re-reads the durable record, checks the message ID and claims
          // its existing retry budget before re-validating the original targets.
          const rows = await messages.retry({
            conversation: item.conversation,
            expectedMessageId: item.messageId,
            automatic: true,
            signal,
          });
          signal.throwIfAborted();
          const pending = rows.find((row) => row.status === 'pending');
          if (Number.isSafeInteger(pending?.retryAt)) nextDue = Math.min(nextDue, pending.retryAt);
          failures = 0;
          channel.notify();
        } catch (error) {
          if (signal.aborted) return;
          if (transientDeliveryError(error)) {
            blockedUntil = now() + deliveryDelay(error, failures++);
          }
          // Re-check the durable deadline soon; errors before a claim must
          // still respect the shared retry-after window of this worker.
          nextDue = Math.min(nextDue, now() + OUTBOX_STEP_MS);
          onError(error);
        }
        // At most one network retry per step; don't starve foreground or inbox.
        break;
      }
      if (queue.length || cursor !== null) delay = OUTBOX_STEP_MS;
      else {
        delay = Math.min(OUTBOX_IDLE_MS, Math.max(OUTBOX_STEP_MS, nextDue - now()));
        onScanError(scanUnavailable);
      }
    } catch (error) {
      if (!signal.aborted) {
        if (transientDeliveryError(error)) blockedUntil = now() + deliveryDelay(error, failures++);
        onError(error);
        onScanError(true);
      }
    } finally {
      running = false;
      if (!signal.aborted) schedule(wakeRequested ? 0 : delay);
    }
  }

  const unsubscribe = channel.subscribeOutbox(wake);
  wake();
  return {
    wake,
    stop() {
      controller.abort();
      clearTimer(timer);
      unsubscribe();
      queue = [];
    },
  };
}
