import { useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import ParallaxWordmark from './components/branding/ParallaxWordmark.jsx';
import AuthCube from './components/auth/AuthCube.jsx';

import {
  canAnimate,
  captureBrandElements,
  morphBrandGlyphs,
  rotateAuthCube,
} from './utils/brandMorph.js';

import './App.css';
import './utils/brandMorph.css';

function App() {
  const [screen, setScreen] = useState('landing');

  const mainRef = useRef(null);
  const transitionLock = useRef(false);

  /* ========================================
     BRAND ELEMENT REFERENCES
     ======================================== */

  function getBrandElements() {
    const main = mainRef.current;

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
     SCREEN STATE
     ======================================== */

  function updateScreen(nextScreen) {
    flushSync(() => {
      setScreen(nextScreen);
    });
  }

  /* ========================================
     NAVIGATION AND MOTION CONTROLLER
     ======================================== */

  async function navigate(nextScreen) {
    if (transitionLock.current || screen === nextScreen) {
      return;
    }

    transitionLock.current = true;

    const main = mainRef.current;

    try {
      const isBrandTransition = screen === 'landing' || nextScreen === 'landing';

      const animationEnabled = canAnimate();

      const sourceSnapshots =
        animationEnabled && isBrandTransition ? captureBrandElements(getBrandElements()) : null;

      main.inert = true;

      /* Reduced-motion or unsupported browser */

      if (!animationEnabled) {
        main.querySelector('.auth-cube__face.is-active form')?.reset();

        updateScreen(nextScreen);

        return;
      }

      /* Landing and authentication transformations */

      if (isBrandTransition) {
        if (!sourceSnapshots) {
          updateScreen(nextScreen);
          return;
        }

        main.classList.add('is-morphing');

        updateScreen(nextScreen);

        const targets = getBrandElements();

        if (targets.every(Boolean)) {
          await morphBrandGlyphs(sourceSnapshots, targets, nextScreen === 'landing');
        }
      } else {
        /* Login and signup cube rotation */

        const cube = main.querySelector('.auth-cube');

        if (cube) {
          await rotateAuthCube(cube, screen, nextScreen);
        }

        main.querySelector('.auth-cube__face.is-active form')?.reset();

        updateScreen(nextScreen);
      }
    } catch (error) {
      console.warn('Interface transition interrupted:', error.name);

      main.querySelector('.auth-cube__face.is-active form')?.reset();

      updateScreen(nextScreen);
    } finally {
      main.classList.remove('is-morphing');

      main.inert = false;
      transitionLock.current = false;

      /* Restore keyboard focus */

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

  /* ========================================
     APPLICATION ROOT
     ======================================== */

  return (
    <main className="landing" ref={mainRef}>
      {screen === 'landing' ? (
        <section className="landing__content">
          <ParallaxWordmark />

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
        <AuthCube screen={screen} onNavigate={navigate} />
      )}
    </main>
  );
}

export default App;
