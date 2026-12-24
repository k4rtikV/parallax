// A bounded, disposable notification channel. The database remains authoritative.
// No message IDs, ciphertext, content or delivery state are written to this stream.
export function createRealtimeInbox({
  maxConnections = 128,
  maxPerAccount = 5,
  heartbeatMs = 15000,
  lifetimeMs = 120000,
} = {}) {
  const connections = new Set();
  const counts = new Map();
  let stopped = false;

  function subscribe({ accountId, conversationId, res, authorize, expiresAt }) {
    if (res.destroyed || res.writableEnded) return true;
    if (
      stopped ||
      connections.size >= maxConnections ||
      (counts.get(accountId) ?? 0) >= maxPerAccount
    )
      return false;

    let closed = false;
    let checking = false;
    let heartbeat;
    let lifetime;

    function close() {
      if (closed) return;
      closed = true;
      clearInterval(heartbeat);
      clearTimeout(lifetime);
      connections.delete(connection);
      const remaining = counts.get(accountId) - 1;
      if (remaining) counts.set(accountId, remaining);
      else counts.delete(accountId);
      res.off('close', close);
      res.off('error', close);
      if (!res.destroyed && !res.writableEnded) res.end();
    }

    function write(frame) {
      if (closed) return;
      try {
        // Never accumulate an unbounded queue for a slow or disconnected client.
        if (!res.write(frame)) {
          res.destroy();
          close();
        }
      } catch {
        close();
      }
    }

    async function notify() {
      if (closed || checking) return;
      checking = true;
      try {
        // Recheck the cookie session before emitting even a content-free hint.
        if (!(await authorize())) close();
        else write('event: inbox\ndata: {}\n\n');
      } catch {
        close();
      } finally {
        checking = false;
      }
    }

    const connection = { accountId, conversationId, notify, close };
    connections.add(connection);
    counts.set(accountId, (counts.get(accountId) ?? 0) + 1);
    res.once('close', close);
    res.once('error', close);
    try {
      res.set({
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, no-transform',
        'X-Accel-Buffering': 'no',
      });
      res.flushHeaders();
      heartbeat = setInterval(() => write('event: heartbeat\ndata: {}\n\n'), heartbeatMs);
      lifetime = setTimeout(close, Math.max(0, Math.min(lifetimeMs, expiresAt - Date.now())));
      heartbeat.unref?.();
      lifetime.unref?.();
      write('event: ready\ndata: {}\n\n');
    } catch {
      close();
    }
    return true;
  }

  function publish({ recipientAccountId, conversationId }) {
    for (const connection of connections) {
      if (
        connection.accountId === recipientAccountId &&
        (connection.conversationId === null || connection.conversationId === conversationId)
      )
        void connection.notify();
    }
  }

  function closeAll() {
    stopped = true;
    for (const connection of connections) connection.close();
  }

  return { subscribe, publish, closeAll };
}
