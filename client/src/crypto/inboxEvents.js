// SSE hints are not delivery events. Only the signed inbox may change history.
export function openInboxEvents({
  conversationId = null,
  sessionId,
  onReady,
  onInbox,
  onUnavailable,
  EventSourceClass = globalThis.EventSource,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
}) {
  let source;
  let reconnect;
  let watchdog;
  let closed = false;
  let ready = false;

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

  function connect() {
    if (closed || !EventSourceClass) return;
    try {
      const current = new EventSourceClass(
        '/api/conversations' +
          (conversationId === null ? '' : '/' + encodeURIComponent(conversationId)) +
          '/events?sessionId=' +
          encodeURIComponent(sessionId),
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

  connect();
  return () => {
    closed = true;
    clearTimer(reconnect);
    disconnect();
  };
}
