import { getOwnershipLockName } from './cryptoIdentity.js';

export async function acquireCryptoOwnership(accountId, locks = globalThis.navigator?.locks) {
  if (typeof locks?.request !== 'function') {
    throw new Error('This browser does not support exclusive crypto-store ownership.');
  }

  let resolveAcquired;
  let rejectAcquired;
  let releaseHeldLock;

  const acquired = new Promise((resolve, reject) => {
    resolveAcquired = resolve;
    rejectAcquired = reject;
  });

  const held = new Promise((resolve) => {
    releaseHeldLock = resolve;
  });

  const task = locks.request(
    getOwnershipLockName(accountId),

    {
      mode: 'exclusive',
      ifAvailable: true,
    },

    async (lock) => {
      if (!lock) {
        throw new Error('Encryption is already unlocked in another Parallax tab.');
      }

      resolveAcquired();

      /*
       * Retain ownership until the crypto
       * engine has been explicitly closed.
       */

      await held;
    },
  );

  task.catch(rejectAcquired);

  await acquired;

  let released = false;

  return async function releaseOwnership() {
    if (!released) {
      released = true;

      releaseHeldLock();
    }

    await task;
  };
}
