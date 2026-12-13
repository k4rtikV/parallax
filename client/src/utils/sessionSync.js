const CHANNEL_NAME = 'parallax-auth-events-v1';

const LOCK_NAME = 'parallax-auth-mutation-v1';

const SESSION_CHANGED = 'session-changed';

let channel = null;

/* ========================================
   SUBSCRIBE TO SESSION INVALIDATION
   ======================================== */

export function subscribeSessionChanges(callback) {
  if (typeof window.BroadcastChannel !== 'function') {
    return () => {};
  }

  let connection;

  try {
    connection = new BroadcastChannel(CHANNEL_NAME);
  } catch {
    return () => {};
  }

  channel = connection;

  function handleMessage(event) {
    if (event.data === SESSION_CHANGED) {
      callback();
    }
  }

  connection.addEventListener('message', handleMessage);

  return () => {
    connection.removeEventListener('message', handleMessage);

    if (channel === connection) {
      channel = null;
    }

    connection.close();
  };
}

/* ========================================
   NOTIFY OTHER TABS
   ======================================== */

function notifySessionChange() {
  try {
    channel?.postMessage(SESSION_CHANGED);
  } catch {
    /*
     * Failure to notify another tab must
     * not change the outcome of an API request.
     */
  }
}

/* ========================================
   SERIALIZE AUTHENTICATION MUTATIONS
   ======================================== */

export async function runSessionMutation(operation) {
  async function execute() {
    try {
      return await operation();
    } finally {
      /*
       * Even a failed request may have
       * reached the server before timing out.
       */

      notifySessionChange();
    }
  }

  if (typeof navigator.locks?.request === 'function') {
    return navigator.locks.request(
      LOCK_NAME,

      {
        mode: 'exclusive',
        signal: AbortSignal.timeout(15000),
      },

      execute,
    );
  }

  /*
   * Compatibility fallback.
   * Local controller locking and server
   * validation remain active, but there is
   * no cross-tab mutation serialization.
   */

  return execute();
}
