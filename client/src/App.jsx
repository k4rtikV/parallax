import { useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import ParallaxWordmark from './components/branding/ParallaxWordmark.jsx';
import AuthCube from './components/auth/AuthCube.jsx';

import { canAnimate, morphBrandGlyphs, rotateAuthCube } from './utils/brandMorph.js';

import './App.css';

function App() {
  const [screen, setScreen] = useState('landing');

  const mainRef = useRef(null);
  const transitionLock = useRef(false);

  function getGlyphs() {
    const main = mainRef.current;

    const scope = main.querySelector('.auth-cube__face.is-active') ?? main;

    return [
      scope.querySelector('.brand-glyph--first'),
      scope.querySelector('.brand-glyph--second'),
    ];
  }

  function updateScreen(nextScreen) {
    flushSync(() => {
      setScreen(nextScreen);
    });
  }

  async function navigate(nextScreen) {
    if (transitionLock.current || screen === nextScreen) {
      return;
    }

    transitionLock.current = true;

    const main = mainRef.current;

    main.inert = true;

    try {
      const isBrandTransition = screen === 'landing' || nextScreen === 'landing';

      if (!canAnimate()) {
        main.querySelector('.auth-cube__face.is-active form')?.reset();

        updateScreen(nextScreen);

        return;
      }

      if (isBrandTransition) {
        const sourceGlyphs = getGlyphs();

        if (!sourceGlyphs.every(Boolean)) {
          updateScreen(nextScreen);
          return;
        }

        const sourceRects = sourceGlyphs.map((glyph) => glyph.getBoundingClientRect());

        main.classList.add('is-morphing');

        updateScreen(nextScreen);

        const targets = getGlyphs();

        if (targets.every(Boolean)) {
          await morphBrandGlyphs(sourceRects, targets, nextScreen === 'landing');
        }
      } else {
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

      const focusTarget = document.getElementById(
        nextScreen === 'landing' ? 'landing-login' : `${nextScreen}-heading`,
      );

      focusTarget?.focus({ preventScroll: true });
    }
  }

  return (
    <main className="landing" ref={mainRef}>
      {screen === 'landing' ? (
        <section className="landing__content">
          <ParallaxWordmark />

          <div className="landing__actions">
            <button
              id="landing-login"
              className="auth-button auth-button--primary"
              onClick={() => navigate('login')}
            >
              Login
            </button>

            <button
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
