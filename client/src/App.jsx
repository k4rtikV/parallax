import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';

import { flushSync } from 'react-dom';

import ParallaxWordmark from './components/branding/ParallaxWordmark.jsx';
import AuthCube from './components/auth/AuthCube.jsx';
import AppShell from './components/shell/AppShell.jsx';

import AuthFlowContext from './context/AuthFlowContext.js';

import {
  AuthApiError,
  getIdentity,
  loginAccount,
  signupAccount,
  logoutAccount,
  logoutAllSessions,
  revokeSession,
  ensureCurrentIdentity,
} from './api/authApi.js';

import { runSessionMutation, subscribeSessionChanges } from './utils/sessionSync.js';

import {
  canAnimate,
  captureBrandElements,
  morphBrandGlyphs,
  rotateAuthCube,
} from './utils/brandMorph.js';

import { canAnimateShell, captureShellSurfaces, morphShellSurfaces } from './utils/shellMorph.js';

import { captureWordmark, animateWordmarkReturn } from './utils/wordmarkReturn.js';

import './App.css';
import './utils/brandMorph.css';
import './utils/shellMorph.css';
import './utils/wordmarkReturn.css';

function App() {
  const [screen, setScreen] = useState('checking');

  const [identity, setIdentity] = useState(null);

  const [sessionError, setSessionError] = useState('');

  const [logoutError, setLogoutError] = useState(null);

  const [sessionRevision, setSessionRevision] = useState(0);

  const [loggingOut, setLoggingOut] = useState(false);

  const [enteringShell, setEnteringShell] = useState(false);

  const [returningWordmark, setReturningWordmark] = useState(false);

  const [motionPreference, setMotionPreference] = useState('system');

  const mainRef = useRef(null);

  const shellRootRef = useRef(null);

  const landingWordmarkRef = useRef(null);

  const mountedRef = useRef(false);

  const transitionLock = useRef(false);

  const shellMotionRef = useRef(null);

  const identityRequestRef = useRef(null);

  const pendingSessionSync = useRef(false);

  /* ========================================
     CANCEL OBSOLETE SESSION CHECKS
     ======================================== */

  const cancelIdentityCheck = useCallback(() => {
    const controller = identityRequestRef.current;

    identityRequestRef.current = null;

    controller?.abort();
  }, []);

  /* ========================================
     RESTORE OR REVALIDATE SESSION
     ======================================== */

  const checkSession = useCallback(async () => {
    if (transitionLock.current || identityRequestRef.current) {
      return;
    }

    const controller = new AbortController();

    identityRequestRef.current = controller;

    try {
      const nextIdentity = await getIdentity(controller.signal);

      if (!mountedRef.current || identityRequestRef.current !== controller) {
        return;
      }

      setIdentity(nextIdentity);

      setSessionError('');

      if (!nextIdentity) {
        setLogoutError(null);
      }

      setScreen((currentScreen) => {
        if (nextIdentity) {
          return 'shell';
        }

        /*
         * Do not discard an authentication form
         * merely because another signed-out tab
         * attempted to authenticate.
         */

        if (currentScreen === 'login' || currentScreen === 'signup') {
          return currentScreen;
        }

        return 'landing';
      });
    } catch (error) {
      if (
        !mountedRef.current ||
        controller.signal.aborted ||
        identityRequestRef.current !== controller
      ) {
        return;
      }

      /*
       * A connection failure is not proof
       * that the account has logged out.
       *
       * Hide the shell until the session
       * can be verified again.
       */

      setIdentity(null);

      setSessionError(error.message || 'Unable to verify your session.');

      setScreen('unavailable');
    } finally {
      if (identityRequestRef.current === controller) {
        identityRequestRef.current = null;
      }
    }
  }, []);

  /* ========================================
     CROSS-TAB SESSION SYNCHRONIZATION
     ======================================== */

  const requestSessionSync = useCallback(() => {
    if (!mountedRef.current) {
      return;
    }

    if (transitionLock.current) {
      pendingSessionSync.current = true;

      return;
    }

    pendingSessionSync.current = false;

    cancelIdentityCheck();

    void checkSession();
  }, [cancelIdentityCheck, checkSession]);

  function releaseTransition() {
    transitionLock.current = false;

    if (mountedRef.current && pendingSessionSync.current) {
      requestSessionSync();
    }
  }

  /* ========================================
     APPLICATION LIFECYCLE
     ======================================== */

  useEffect(() => {
    mountedRef.current = true;

    void checkSession();

    return () => {
      mountedRef.current = false;

      cancelIdentityCheck();

      shellMotionRef.current?.cancel();

      shellMotionRef.current = null;
    };
  }, [checkSession, cancelIdentityCheck]);

  /* ========================================
     SUBSCRIBE TO CROSS-TAB AUTH EVENTS
     ======================================== */

  useEffect(() => {
    return subscribeSessionChanges(() => {
      setSessionRevision((current) => current + 1);

      requestSessionSync();
    });
  }, [requestSessionSync]);

  /* ========================================
     DOCUMENT LAYOUT
     ======================================== */

  useLayoutEffect(() => {
    document.body.classList.toggle('shell-preview-page', screen === 'shell');

    return () => {
      document.body.classList.remove('shell-preview-page');
    };
  }, [screen]);

  /* ========================================
     SESSION REVALIDATION ON RETURN
     ======================================== */

  useEffect(() => {
    if (screen !== 'shell') {
      return;
    }

    function revalidate() {
      if (document.visibilityState === 'visible') {
        void checkSession();
      }
    }

    window.addEventListener('focus', revalidate);

    window.addEventListener('pageshow', revalidate);

    document.addEventListener('visibilitychange', revalidate);

    return () => {
      window.removeEventListener('focus', revalidate);

      window.removeEventListener('pageshow', revalidate);

      document.removeEventListener('visibilitychange', revalidate);
    };
  }, [screen, checkSession]);

  /* ========================================
     LOCAL SESSION EXPIRATION BOUNDARY
     ======================================== */

  useEffect(() => {
    if (screen !== 'shell' || !identity || loggingOut || enteringShell) {
      return;
    }

    const expiresAt = Math.min(
      Date.parse(identity.session.expiresAt),

      Date.parse(identity.session.absoluteExpiresAt),
    );

    const delay = Math.max(0, expiresAt - Date.now());

    /*
     * Browser timers cannot safely represent
     * delays greater than 2^31 - 1 ms.
     */

    const maximumDelay = 2147483647;

    const timeout = window.setTimeout(
      () => {
        cancelIdentityCheck();

        setIdentity(null);

        setSessionError('Your session needs to be verified again.');

        setScreen('unavailable');
      },
      Math.min(delay, maximumDelay),
    );

    return () => {
      window.clearTimeout(timeout);
    };
  }, [screen, identity, loggingOut, enteringShell, cancelIdentityCheck]);

  /* ========================================
     MOTION PREFERENCES
     ======================================== */

  function motionAllowed() {
    return motionPreference !== 'reduced';
  }

  function updateMotionPreference(preference) {
    if (preference === 'system' || preference === 'reduced') {
      setMotionPreference(preference);
    }
  }

  /* ========================================
     EXISTING BRAND GEOMETRY
     ======================================== */

  function getBrandElements() {
    const main = mainRef.current;

    if (!main) {
      return [];
    }

    const activeFace = main.querySelector('.auth-cube__face.is-active');

    const scope = activeFace ?? main;

    return [
      scope.querySelector('.brand-glyph--first'),

      scope.querySelector('.brand-glyph--second'),

      activeFace
        ? scope.querySelector('.auth-form__submit')
        : scope.querySelector('.wordmark__underscore'),
    ];
  }

  /* ========================================
     TRANSITION HELPERS
     ======================================== */

  function updateScreen(nextScreen) {
    flushSync(() => {
      setScreen(nextScreen);
    });
  }

  function focusLanding() {
    document.getElementById('landing-login')?.focus({
      preventScroll: true,
    });
  }

  async function runMotion(motion) {
    if (!motion) {
      return;
    }

    shellMotionRef.current = motion;

    try {
      await motion.finished;
    } finally {
      motion.cancel();

      if (shellMotionRef.current === motion) {
        shellMotionRef.current = null;
      }
    }
  }

  /* ========================================
     LANDING AND AUTHENTICATION NAVIGATION
     ======================================== */

  async function navigate(nextScreen) {
    if (transitionLock.current || screen === nextScreen || screen === 'shell') {
      return;
    }

    const main = mainRef.current;

    if (!main) {
      return;
    }

    transitionLock.current = true;

    if (identityRequestRef.current) {
      pendingSessionSync.current = true;

      cancelIdentityCheck();
    }

    try {
      const isBrandTransition = screen === 'landing' || nextScreen === 'landing';

      const animationEnabled = motionAllowed() && canAnimate();

      const sourceSnapshots =
        animationEnabled && isBrandTransition ? captureBrandElements(getBrandElements()) : null;

      main.inert = true;

      if (!animationEnabled) {
        main.querySelector('.auth-cube__face.is-active form')?.reset();

        updateScreen(nextScreen);

        return;
      }

      if (isBrandTransition) {
        if (!sourceSnapshots) {
          updateScreen(nextScreen);

          return;
        }

        main.classList.add('is-morphing');

        updateScreen(nextScreen);

        const targets = getBrandElements();

        if (targets.length === 3 && targets.every(Boolean)) {
          await morphBrandGlyphs(
            sourceSnapshots,

            targets,

            nextScreen === 'landing',
          );
        }
      } else {
        const cube = main.querySelector('.auth-cube');

        if (cube) {
          await rotateAuthCube(
            cube,

            screen,

            nextScreen,
          );
        }

        if (!mountedRef.current) {
          return;
        }

        main.querySelector('.auth-cube__face.is-active form')?.reset();

        updateScreen(nextScreen);
      }
    } catch {
      if (mountedRef.current) {
        updateScreen(nextScreen);
      }
    } finally {
      main.classList.remove('is-morphing');

      main.inert = false;

      releaseTransition();

      if (mountedRef.current) {
        const targetId =
          nextScreen === 'landing'
            ? screen === 'signup'
              ? 'landing-signup'
              : 'landing-login'
            : `${nextScreen}-heading`;

        document.getElementById(targetId)?.focus({
          preventScroll: true,
        });
      }
    }
  }

  /* ========================================
     REAL AUTHENTICATION
     ======================================== */

  async function authenticate(mode, credentials) {
    if (transitionLock.current || (screen !== 'login' && screen !== 'signup')) {
      return;
    }

    transitionLock.current = true;

    cancelIdentityCheck();

    try {
      /*
       * Serialize cooperating browser tabs
       * before establishing a session.
       */

      const nextIdentity = await runSessionMutation(async () => {
        const existing = await getIdentity();

        if (existing) {
          pendingSessionSync.current = true;

          throw new AuthApiError(
            409,

            'SESSION_CHANGED',

            'This browser already has an authenticated session.',
          );
        }

        /*
         * Discard an inaccessible or expired
         * cookie before signing in again.
         */

        await logoutAccount();

        return mode === 'signup' ? signupAccount(credentials) : loginAccount(credentials);
      });

      if (!mountedRef.current) {
        return;
      }

      let sources = null;

      try {
        if (motionAllowed() && canAnimateShell()) {
          sources = captureShellSurfaces(getBrandElements().slice(0, 2));
        }
      } catch {
        /*
         * Decorative geometry failures must
         * not invalidate successful login.
         */
      }

      const main = mainRef.current;

      if (main) {
        main.inert = true;

        main.querySelector('.auth-cube__face.is-active form')?.reset();
      }

      flushSync(() => {
        setIdentity(nextIdentity);

        setSessionError('');

        setLogoutError(null);

        setReturningWordmark(false);

        setEnteringShell(Boolean(sources));

        setScreen('shell');
      });

      /* ====================================
         AUTHENTICATION TO SHELL TRANSITION
         ==================================== */

      try {
        const root = shellRootRef.current;

        if (sources && root) {
          const destinations = captureShellSurfaces([
            root.querySelector('.shell-topbar'),

            root.querySelector('.shell-footer'),
          ]);

          if (destinations) {
            await runMotion(
              morphShellSurfaces(
                sources,

                destinations,
              ),
            );
          }
        }
      } catch {
        /*
         * Keep the confirmed account open
         * even when motion is interrupted.
         */
      }

      if (mountedRef.current) {
        flushSync(() => {
          setEnteringShell(false);
        });

        shellRootRef.current
          ?.querySelector('.shell-navigation__button[aria-current="page"]')
          ?.focus({
            preventScroll: true,
          });
      }
    } catch (error) {
      /*
       * A failed HTTP response does not always
       * mean the server failed to create
       * a session. Reconcile ambiguous results.
       */

      if (
        error.code === 'NETWORK_ERROR' ||
        error.code === 'SESSION_NOT_CONFIRMED' ||
        error.code === 'INVALID_RESPONSE' ||
        error.code === 'ACCOUNT_CREATED_LOGIN_FAILED'
      ) {
        pendingSessionSync.current = true;
      }

      throw error;
    } finally {
      if (mountedRef.current) {
        setEnteringShell(false);
      }

      releaseTransition();
    }
  }

  /* ========================================
     AUTHENTICATED SESSION MANAGEMENT
     ======================================== */

  async function manageSession(kind, sessionId = null) {
    if (transitionLock.current || screen !== 'shell' || !identity) {
      return false;
    }

    if (kind !== 'logout' && kind !== 'logout-all' && kind !== 'revoke') {
      return false;
    }

    const expectedIdentity = identity;

    const shouldExit =
      kind === 'logout' || kind === 'logout-all' || sessionId === identity.session.id;

    transitionLock.current = true;

    cancelIdentityCheck();

    setLoggingOut(true);

    setLogoutError(null);

    /* ====================================
       AUTHORITATIVE SERVER OPERATION
       ==================================== */

    try {
      await runSessionMutation(async () => {
        /*
         * Confirm that the cookie has not
         * changed while waiting for another tab.
         */

        await ensureCurrentIdentity(expectedIdentity);

        switch (kind) {
          case 'logout':
            await logoutAccount();

            break;

          case 'logout-all':
            await logoutAllSessions();

            break;

          case 'revoke': {
            const result = await revokeSession(sessionId);

            if (result.currentSessionRevoked !== shouldExit) {
              throw new AuthApiError(
                409,

                'SESSION_CHANGED',

                'The session changed during revocation.',
              );
            }

            break;
          }

          default:
            break;
        }
      });
    } catch (error) {
      if (mountedRef.current) {
        setLogoutError({
          sessionId: expectedIdentity.session.id,

          message: error.message || 'The session operation could not be confirmed.',
        });

        setLoggingOut(false);

        pendingSessionSync.current = true;
      }

      releaseTransition();

      return false;
    }

    /* ====================================
       ANOTHER SESSION WAS REVOKED
       ==================================== */

    if (!shouldExit) {
      if (mountedRef.current) {
        setLoggingOut(false);

        setSessionRevision((current) => current + 1);
      }

      releaseTransition();

      return true;
    }

    if (!mountedRef.current) {
      releaseTransition();

      return true;
    }

    /* ====================================
       CURRENT SESSION HAS BEEN REVOKED
       ==================================== */

    try {
      const root = shellRootRef.current;

      const shell = root?.querySelector('.app-shell');

      const sourceWordmark = root?.querySelector('.shell-topbar__brand')?.firstElementChild;

      let source = null;

      if (motionAllowed() && shell?.dataset.motion !== 'off' && canAnimateShell()) {
        source = captureWordmark(sourceWordmark);
      }

      if (root) {
        root.inert = true;
      }

      /*
       * Server-side revocation is confirmed.
       * Unmount all account-local interface state.
       */

      flushSync(() => {
        setIdentity(null);

        setEnteringShell(false);

        setReturningWordmark(Boolean(source));

        setScreen('landing');
      });

      if (source) {
        await runMotion(
          animateWordmarkReturn(
            source,

            landingWordmarkRef.current,
          ),
        );
      }
    } catch {
      /*
       * Animation failure must not prevent
       * a confirmed logout.
       */
    } finally {
      shellMotionRef.current?.cancel();

      shellMotionRef.current = null;

      if (mountedRef.current) {
        flushSync(() => {
          setIdentity(null);

          setLoggingOut(false);

          setEnteringShell(false);

          setReturningWordmark(false);

          setScreen('landing');
        });

        focusLanding();
      }

      releaseTransition();
    }

    return true;
  }

  /* ========================================
     INITIAL SESSION CHECK
     ======================================== */

  if (screen === 'checking' || screen === 'unavailable') {
    return (
      <main className="landing">
        <section className="landing__content auth-session-gate" aria-busy={screen === 'checking'}>
          <ParallaxWordmark />

          <p role="status">{screen === 'checking' ? 'Checking your session…' : sessionError}</p>

          {screen === 'unavailable' && (
            <button
              type="button"
              className="auth-button auth-button--secondary"
              onClick={() => {
                setScreen('checking');

                void checkSession();
              }}
            >
              Try again
            </button>
          )}
        </section>
      </main>
    );
  }

  /* ========================================
     AUTHENTICATED APPLICATION
     ======================================== */

  if (screen === 'shell' && identity) {
    return (
      <div
        ref={shellRootRef}
        className={['flow-shell-root', enteringShell ? 'is-shell-entering' : '']
          .filter(Boolean)
          .join(' ')}
        inert={enteringShell}
      >
        <AppShell
          key={`${identity.user.id}:${identity.session.id}`}
          account={identity.user}
          sessionId={identity.session.id}
          sessionRevision={sessionRevision}
          motionPreference={motionPreference}
          onMotionPreferenceChange={updateMotionPreference}
          onLogout={() => manageSession('logout')}
          onSessionAction={manageSession}
          onSessionInvalidated={requestSessionSync}
          logoutPending={loggingOut}
          logoutError={logoutError?.sessionId === identity.session.id ? logoutError.message : ''}
          onDismissLogoutError={() => setLogoutError(null)}
        />
      </div>
    );
  }

  /* ========================================
     LANDING AND AUTHENTICATION
     ======================================== */

  return (
    <main
      ref={mainRef}
      className={['landing', returningWordmark ? 'is-wordmark-returning' : '']
        .filter(Boolean)
        .join(' ')}
      data-motion={motionAllowed() ? 'on' : 'off'}
      inert={returningWordmark}
    >
      {screen === 'landing' ? (
        <section className="landing__content">
          <div ref={landingWordmarkRef} className="landing__wordmark-motion">
            <ParallaxWordmark />
          </div>

          <div className="landing__actions">
            <button
              id="landing-login"
              type="button"
              className="auth-button auth-button--primary"
              onClick={() => navigate('login')}
            >
              Login
            </button>

            <button
              id="landing-signup"
              type="button"
              className="auth-button auth-button--secondary"
              onClick={() => navigate('signup')}
            >
              Sign up
            </button>
          </div>
        </section>
      ) : (
        <AuthFlowContext.Provider value={authenticate}>
          <AuthCube screen={screen} onNavigate={navigate} />
        </AuthFlowContext.Provider>
      )}
    </main>
  );
}

export default App;
