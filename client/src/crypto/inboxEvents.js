// SSE hints are not delivery events. Only the signed inbox may change history.
export function openInboxEvents({
  conversationId = null,
  sessionId,
  onReady,
  onInbox,
  onUnavailable,
  getProof,
  EventSourceClass = globalThis.EventSource,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
}) {
  let source;
  let reconnect;
  let watchdog;
  let closed = false;
  let ready = false;
  const controller = new AbortController();

  function disconnect() {
    clearTimer(watchdog);
    source?.close();
    source = undefined;
  }

  function retry() {
    if (closed) return;
    const delay = ready ? 2000 : 15000;
    ready = false;
    disconnect();
    onUnavailable();
    clearTimer(reconnect);
    reconnect = setTimer(connect, delay);
  }

  function touch() {
    clearTimer(watchdog);
    watchdog = setTimer(retry, 35000);
  }

  function open(proof) {
    if (closed || !EventSourceClass) return;
    try {
      const params = new URLSearchParams({ sessionId });
      if (proof) {
        params.set('deviceId', proof.deviceId);
        params.set('issuedAt', String(proof.issuedAt));
        params.set('signature', proof.signature);
      }
      const current = new EventSourceClass(
        '/api/conversations' +
          (conversationId === null ? '' : '/' + encodeURIComponent(conversationId)) +
          '/events?' +
          params.toString(),
      );
      source = current;
      const active = () => !closed && source === current;
      current.addEventListener('ready', () => {
        if (!active()) return;
        ready = true;
        touch();
        onReady();
      });
      current.addEventListener('heartbeat', () => {
        if (active()) touch();
      });
      current.addEventListener('inbox', () => {
        if (!active()) return;
        touch();
        onInbox();
      });
      current.addEventListener('error', () => {
        if (active()) retry();
      });
      touch();
    } catch {
      retry();
    }
  }

  function connect() {
    if (closed || !EventSourceClass) return;
    if (!getProof) return open();
    // The signing capability remains in the unlocked lease, including on
    // reconnect. A busy/locked engine falls back to the existing polling.
    Promise.resolve()
      .then(() => getProof({ conversationId, signal: controller.signal }))
      .then((proof) => {
        if (!closed) open(proof);
      })
      .catch(() => {
        if (!closed) retry();
      });
  }

  connect();
  return () => {
    closed = true;
    controller.abort();
    clearTimer(reconnect);
    disconnect();
  };
}
