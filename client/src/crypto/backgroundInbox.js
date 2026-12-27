import { deliveryDelay, transientDeliveryError } from './deliveryRetry.js';

export const BACKGROUND_STEP_MS = 4000;
export const BACKGROUND_LIVE_MS = 30000;
export const BACKGROUND_FALLBACK_MS = 8000;

// One event source per unlocked workspace, shared by active and background sync.
export function createInboxSignal() {
  let live = false;
  let held = 0;
  const listeners = new Set();
  const outboxListeners = new Set();
  return {
    live: () => live,
    subscribe(listener) {
      listeners.add(listener);
      listener(live);
      return () => listeners.delete(listener);
    },
    notify(connected = live) {
      live = connected;
      for (const listener of listeners) listener(live);
    },
    subscribeOutbox(listener) {
      outboxListeners.add(listener);
      return () => outboxListeners.delete(listener);
    },
    notifyOutbox() {
      for (const listener of outboxListeners) listener();
    },
    hold() {
      held++;
      let released = false;
      return () => {
        if (!released) {
          released = true;
          held--;
        }
      };
    },
    foregroundBusy: () => held > 0,
  };
}

// Manual operations wait behind an already-running background step rather than
// silently swallowing a click. Foreground holds prevent new background work.
export async function waitForCryptoIdle(messages, signal) {
  while (messages.busy()) {
    signal.throwIfAborted();
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  signal.throwIfAborted();
}

export function startBackgroundInbox({
  messages,
  channel,
  getForeground,
  onFound,
  onUnread,
  onError,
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
  let queued = [];
  let more = false;
  let failures = 0;

  function schedule(delay) {
    clearTimer(timer);
    scheduledAt = Infinity;
    if (signal.aborted || !online()) return;
    const wait = Math.max(delay, lastStarted + BACKGROUND_STEP_MS - now(), blockedUntil - now());
    scheduledAt = now() + wait;
    timer = setTimer(() => void tick(), wait);
  }

  function wake() {
    if (signal.aborted || !online()) return;
    wakeRequested = true;
    if (running) return;
    const target = Math.max(now(), lastStarted + BACKGROUND_STEP_MS, blockedUntil);
    if (target < scheduledAt) schedule(0);
  }

  function foregroundBlocks() {
    return getForeground().paused || channel.foregroundBusy() || messages.busy();
  }

  async function tick() {
    scheduledAt = Infinity;
    if (signal.aborted || !online()) return;
    if (foregroundBlocks()) {
      schedule(BACKGROUND_STEP_MS);
      return;
    }
    running = true;
    wakeRequested = false;
    lastStarted = now();
    let next = channel.live() ? BACKGROUND_LIVE_MS : BACKGROUND_FALLBACK_MS;
    try {
      if (!queued.length) {
        const page = await messages.pendingConversations({ after: cursor, signal });
        signal.throwIfAborted();
        cursor = page.nextCursor;
        queued = page.conversations.filter((conversation) => conversation.peer.username);
        onFound(page.conversations);
      }
      // The active chat owns its inbox and retry schedule. Other conversations
      // share the one crypto operation slot; process at most one per step.
      while (queued.length && queued[0].id === getForeground().activeId) queued.shift();
      if (queued.length && !foregroundBlocks() && online()) {
        const conversation = queued.shift();
        try {
          const result = await messages.sync({ conversation, signal });
          signal.throwIfAborted();
          more ||= result.more === true;
        } finally {
          // A failed ACK can still leave a durable, unread local receipt.
          if (!signal.aborted) {
            const count = await messages.unreadCount(conversation);
            if (!signal.aborted && getForeground().activeId !== conversation.id)
              onUnread(conversation.id, count);
          }
        }
      }
      failures = 0;
      if (queued.length || cursor !== null) next = BACKGROUND_STEP_MS;
      else if (more) {
        more = false;
        next = BACKGROUND_STEP_MS;
      }
      onError(null);
    } catch (error) {
      if (!signal.aborted) {
        // A broken conversation must not permanently block the next on the list.
        const transient = transientDeliveryError(error);
        const delay = transient
          ? deliveryDelay(error, failures++)
          : queued.length || cursor !== null
            ? BACKGROUND_STEP_MS
            : BACKGROUND_LIVE_MS;
        if (transient) blockedUntil = now() + delay;
        next = delay;
        onError(error);
      }
    } finally {
      running = false;
      if (!signal.aborted) schedule(wakeRequested ? 0 : next);
    }
  }

  const unsubscribe = channel.subscribe(wake);
  return {
    wake,
    stop() {
      controller.abort();
      clearTimer(timer);
      unsubscribe();
      queued = [];
    },
  };
}
