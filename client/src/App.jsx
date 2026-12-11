import { useLayoutEffect, useRef, useState } from 'react';

import { flushSync } from 'react-dom';

import ParallaxWordmark from './components/branding/ParallaxWordmark.jsx';
import AuthCube from './components/auth/AuthCube.jsx';

import PreviewFlowContext from './context/PreviewFlowContext.js';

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

/* ========================================
   APPLICATION CONTROLLER
   ======================================== */

function App({ PreviewShell = null }) {
  const [screen, setScreen] = useState('landing');

  const [enteringShell, setEnteringShell] = useState(false);

  const [returningWordmark, setReturningWordmark] = useState(false);

  const [motionPreference, setMotionPreference] = useState('system');

  const mainRef = useRef(null);
  const shellRootRef = useRef(null);
  const landingWordmarkRef = useRef(null);

  const mountedRef = useRef(false);
  const transitionLock = useRef(false);
  const shellMotionRef = useRef(null);

  const previewEnabled = import.meta.env.DEV && PreviewShell !== null;

  /* ========================================
     DOCUMENT LAYOUT
     ======================================== */

  useLayoutEffect(() => {
    if (!previewEnabled) return;

    document.body.classList.toggle('shell-preview-page', screen === 'shell');

    return () => {
      document.body.classList.remove('shell-preview-page');
    };
  }, [previewEnabled, screen]);

  /* ========================================
     CONTROLLER LIFECYCLE
     ======================================== */

  useLayoutEffect(() => {
    mountedRef.current = true;

    return () => {
      mountedRef.current = false;

      shellMotionRef.current?.cancel();

      shellMotionRef.current = null;
    };
  }, []);

  /* ========================================
     MOTION PREFERENCE
     ======================================== */

  function motionAllowed() {
    return !previewEnabled || motionPreference !== 'reduced';
  }

  function updateMotionPreference(preference) {
    if (preference === 'system' || preference === 'reduced') {
      setMotionPreference(preference);
    }
  }

  /* ========================================
     BRAND ELEMENT REFERENCES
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

  /* ========================================
     APPLICATION SURFACE REFERENCES
     ======================================== */

  function getShellElements() {
    const root = shellRootRef.current;

    if (!root) return [];

    return [
      root.querySelector('.shell-topbar'),

      root.querySelector('.shell-footer'),

      root.querySelector('.message-composer'),
    ];
  }

  /* ========================================
     SHARED TRANSITION HELPERS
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

  async function runShellTransition(sources, destinations) {
    const motion = morphShellSurfaces(sources, destinations);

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
    } catch (error) {
      if (!mountedRef.current) return;

      console.warn('Interface transition interrupted:', error.name);

      main.querySelector('.auth-cube__face.is-active form')?.reset();

      updateScreen(nextScreen);
    } finally {
      main.classList.remove('is-morphing');

      main.inert = false;

      transitionLock.current = false;

      if (mountedRef.current) {
        const focusTarget = document.getElementById(
          nextScreen === 'landing'
            ? screen === 'signup'
              ? 'landing-signup'
              : 'landing-login'
            : `${nextScreen}-heading`,
        );

        focusTarget?.focus({
          preventScroll: true,
        });
      }
    }
  }

  /* ========================================
     AUTHENTICATION TO APPLICATION SHELL
   ======================================== */

  async function enterPreview() {
    if (!previewEnabled || transitionLock.current || (screen !== 'login' && screen !== 'signup')) {
      return;
    }

    const main = mainRef.current;

    if (!main) return;

    transitionLock.current = true;

    try {
      const sources =
        motionAllowed() && canAnimateShell() ? captureShellSurfaces(getBrandElements()) : null;

      /*
       * Clear temporary credentials before
       * mounting the development shell.
       */

      main.inert = true;

      main.querySelector('.auth-cube__face.is-active form')?.reset();

      flushSync(() => {
        setReturningWordmark(false);

        setEnteringShell(Boolean(sources));

        setScreen('shell');
      });

      if (!sources || !shellRootRef.current) {
        return;
      }

      const destinations = captureShellSurfaces(getShellElements());

      if (!destinations) return;

      await runShellTransition(sources, destinations);
    } catch {
      if (mountedRef.current) {
        updateScreen('shell');
      }
    } finally {
      shellMotionRef.current?.cancel();

      shellMotionRef.current = null;

      main.inert = false;

      transitionLock.current = false;

      if (mountedRef.current) {
        flushSync(() => {
          setEnteringShell(false);
        });

        shellRootRef.current?.querySelector('.message-workspace__identity h2')?.focus({
          preventScroll: true,
        });
      }
    }
  }

  /* ========================================
     SIMPLIFIED LOGOUT TRANSFORMATION
   ======================================== */

  async function exitPreview() {
    if (!previewEnabled || transitionLock.current || screen !== 'shell') {
      return;
    }

    const shellRoot = shellRootRef.current;

    if (!shellRoot) return;

    transitionLock.current = true;

    try {
      const shell = shellRoot.querySelector('.app-shell');

      const animationEnabled =
        motionAllowed() && shell?.dataset.motion !== 'off' && canAnimateShell();

      /*
       * Capture only the actual topbar
       * wordmark's geometric position.
       */

      const sourceWordmark = shellRoot.querySelector('.shell-topbar__brand')?.firstElementChild;

      const source = animationEnabled ? captureWordmark(sourceWordmark) : null;

      shellRoot.inert = true;

      /*
       * Return directly to the landing page.
       *
       * The application shell and its
       * session-local state are unmounted.
       */

      flushSync(() => {
        setEnteringShell(false);

        setReturningWordmark(Boolean(source));

        setScreen('landing');
      });

      if (!source) return;

      /*
       * Animate the real landing wordmark
       * from its previous top-left position.
       */

      const motion = animateWordmarkReturn(source, landingWordmarkRef.current);

      if (!motion) return;

      shellMotionRef.current = motion;

      await motion.finished;
    } catch {
      /*
       * Logout remains functional even
       * if decorative animation fails.
       */
    } finally {
      shellMotionRef.current?.cancel();

      shellMotionRef.current = null;

      if (mountedRef.current) {
        flushSync(() => {
          setEnteringShell(false);

          setReturningWordmark(false);

          setScreen('landing');
        });

        const main = mainRef.current;

        if (main) {
          main.inert = false;
        }

        focusLanding();
      }

      transitionLock.current = false;
    }
  }

  /* ========================================
     DEVELOPMENT SHELL
   ======================================== */

  if (previewEnabled && screen === 'shell') {
    return (
      <div
        ref={shellRootRef}
        className={['flow-shell-root', enteringShell ? 'is-shell-entering' : '']
          .filter(Boolean)
          .join(' ')}
        inert={enteringShell}
      >
        <PreviewShell
          initialConversationId="direct-radiant"
          motionPreference={motionPreference}
          onMotionPreferenceChange={updateMotionPreference}
          onLogout={exitPreview}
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
        <PreviewFlowContext.Provider value={previewEnabled ? enterPreview : null}>
          <AuthCube screen={screen} onNavigate={navigate} />
        </PreviewFlowContext.Provider>
      )}
    </main>
  );
}

export default App;
