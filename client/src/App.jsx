import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';

import { flushSync } from 'react-dom';

import ParallaxWordmark from './components/branding/ParallaxWordmark.jsx';
import AuthCube from './components/auth/AuthCube.jsx';
import AppShell from './components/shell/AppShell.jsx';

import AuthFlowContext from './context/AuthFlowContext.js';

import { getIdentity, loginAccount, signupAccount, logoutAccount } from './api/authApi.js';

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
  const [logoutError, setLogoutError] = useState('');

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
      setLogoutError('');

      setScreen(nextIdentity ? 'shell' : 'landing');
    } catch (error) {
      if (
        !mountedRef.current ||
        controller.signal.aborted ||
        identityRequestRef.current !== controller
      ) {
        return;
      }

      /*
       * A connection failure is not proof of logout.
       * Hide the shell until identity can be verified.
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

  /*
   * Retain the existing shell document layout.
   * This CSS class is a layout marker, not an
   * authentication or preview-access flag.
   */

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
    if (screen !== 'shell') return;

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
     * Do not send periodic keepalive requests.
     *
     * At the last known expiration boundary,
     * hide the shell until the server verifies
     * whether the session remains valid.
     */

    const timeout = window.setTimeout(() => {
      cancelIdentityCheck();

      setIdentity(null);

      setSessionError('Your session needs to be verified again.');

      setScreen('unavailable');
    }, delay);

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

    if (!main) return [];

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

  function updateScreen(nextScreen) {
    flushSync(() => {
      setScreen(nextScreen);
    });
  }

  function focusLanding() {
    document.getElementById('landing-login')?.focus({ preventScroll: true });
  }

  async function runMotion(motion) {
    if (!motion) return;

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

    if (!main) return;

    transitionLock.current = true;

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
          await morphBrandGlyphs(sourceSnapshots, targets, nextScreen === 'landing');
        }
      } else {
        const cube = main.querySelector('.auth-cube');

        if (cube) {
          await rotateAuthCube(cube, screen, nextScreen);
        }

        if (!mountedRef.current) return;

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

      transitionLock.current = false;

      if (mountedRef.current) {
        const targetId =
          nextScreen === 'landing'
            ? screen === 'signup'
              ? 'landing-signup'
              : 'landing-login'
            : `${nextScreen}-heading`;

        document.getElementById(targetId)?.focus({ preventScroll: true });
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
       * No UI transition until the backend
       * confirms an authenticated identity.
       */

      const nextIdentity =
        mode === 'signup' ? await signupAccount(credentials) : await loginAccount(credentials);

      if (!mountedRef.current) return;

      let sources = null;

      try {
        if (motionAllowed() && canAnimateShell()) {
          sources = captureShellSurfaces(getBrandElements().slice(0, 2));
        }
      } catch {
        /*
         * Decorative geometry failures must
         * not invalidate a successful login.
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
        setLogoutError('');
        setReturningWordmark(false);
        setEnteringShell(Boolean(sources));
        setScreen('shell');
      });

      /*
       * No composer exists for an account
       * without conversations.
       */

      try {
        const root = shellRootRef.current;

        if (sources && root) {
          const destinations = captureShellSurfaces([
            root.querySelector('.shell-topbar'),
            root.querySelector('.shell-footer'),
          ]);

          if (destinations) {
            await runMotion(morphShellSurfaces(sources, destinations));
          }
        }
      } catch {
        /*
         * Keep the confirmed account open
         * even when animation is interrupted.
         */
      }

      if (mountedRef.current) {
        flushSync(() => {
          setEnteringShell(false);
        });

        shellRootRef.current
          ?.querySelector('.shell-navigation__button[aria-current="page"]')
          ?.focus({ preventScroll: true });
      }
    } finally {
      transitionLock.current = false;

      if (mountedRef.current) {
        setEnteringShell(false);
      }
    }
  }

  /* ========================================
     REAL LOGOUT
     ======================================== */

  async function exitSession() {
    if (transitionLock.current || screen !== 'shell') {
      return;
    }

    transitionLock.current = true;

    cancelIdentityCheck();

    setLoggingOut(true);
    setLogoutError('');

    try {
      /*
       * Revoke the server session first.
       *
       * If revocation fails, do not falsely
       * claim that the user has logged out.
       */

      await logoutAccount();
    } catch (error) {
      if (mountedRef.current) {
        setLogoutError(error.message || 'Logout could not be confirmed.');

        setLoggingOut(false);
      }

      transitionLock.current = false;

      return;
    }

    if (!mountedRef.current) {
      transitionLock.current = false;
      return;
    }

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
       * Authentication has been revoked.
       * Unmount all account-local UI state.
       */

      flushSync(() => {
        setIdentity(null);
        setEnteringShell(false);
        setReturningWordmark(Boolean(source));
        setScreen('landing');
      });

      if (source) {
        await runMotion(animateWordmarkReturn(source, landingWordmarkRef.current));
      }
    } catch {
      /*
       * Logout has already succeeded.
       * Animation failure is harmless.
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

      transitionLock.current = false;
    }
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
          motionPreference={motionPreference}
          onMotionPreferenceChange={updateMotionPreference}
          onLogout={exitSession}
          logoutPending={loggingOut}
          logoutError={logoutError}
          onDismissLogoutError={() => setLogoutError('')}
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
