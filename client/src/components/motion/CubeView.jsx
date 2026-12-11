import { useLayoutEffect, useRef, useState } from 'react';

import { flushSync } from 'react-dom';

import './CubeView.css';

const DURATION = 450;
const EASING = 'cubic-bezier(0.65, 0, 0.35, 1)';

function CubeView({ faces, active = true, motionEnabled = true }) {
  const [selectedIndex, setSelectedIndex] = useState(0);

  const stageRef = useRef(null);
  const trackRef = useRef(null);
  const runningRef = useRef(null);

  /* Cancel motion when the workspace is hidden
     or reduced motion becomes active. */

  useLayoutEffect(() => {
    if (!active || !motionEnabled) {
      runningRef.current?.();
    }
  }, [active, motionEnabled]);

  useLayoutEffect(() => {
    return () => {
      runningRef.current?.();
    };
  }, []);

  /* ========================================
     CUBE NAVIGATION
     ======================================== */

  async function navigate(nextIndex) {
    if (
      !active ||
      runningRef.current ||
      selectedIndex === nextIndex ||
      nextIndex < 0 ||
      nextIndex >= faces.length
    ) {
      return;
    }

    const stage = stageRef.current;
    const track = trackRef.current;

    const media = window.matchMedia('(prefers-reduced-motion: reduce)');

    const canAnimate =
      motionEnabled && typeof Element.prototype.animate === 'function' && !media.matches;

    if (!stage || !track || !canAnimate) {
      setSelectedIndex(nextIndex);
      return;
    }

    const width = stage.getBoundingClientRect().width;

    if (width <= 0) {
      setSelectedIndex(nextIndex);
      return;
    }

    const depth = width / 2;

    const startAngle = selectedIndex === 0 ? 0 : -90;

    const endAngle = nextIndex === 0 ? 0 : -90;

    const surfaces = track.querySelectorAll('.cube-view__surface');

    const animations = [];

    let cleaned = false;

    function cancelAnimations() {
      animations.forEach((animation) => {
        animation.cancel();
      });
    }

    function cleanup() {
      if (cleaned) return;

      cleaned = true;

      cancelAnimations();

      stage.classList.remove('is-rotating');

      stage.style.removeProperty('--cube-view-depth');

      stage.inert = false;

      window.removeEventListener('resize', cleanup);

      window.visualViewport?.removeEventListener('resize', cleanup);

      media.removeEventListener('change', cleanup);

      if (runningRef.current === cleanup) {
        runningRef.current = null;
      }
    }

    function animate(element, keyframes) {
      const animation = element.animate(keyframes, {
        duration: DURATION,
        easing: EASING,
        fill: 'both',
      });

      animation.finished.catch(() => {});

      animations.push(animation);
    }

    runningRef.current = cleanup;

    window.addEventListener('resize', cleanup);

    window.visualViewport?.addEventListener('resize', cleanup);

    media.addEventListener('change', cleanup);

    stage.style.setProperty('--cube-view-depth', `${depth}px`);

    stage.classList.add('is-rotating');
    stage.inert = true;

    try {
      flushSync(() => {
        setSelectedIndex(nextIndex);
      });

      if (cleaned) return;

      /* Cube geometry */

      animate(track, [
        {
          transform: `translateZ(${-depth}px) ` + `rotateY(${startAngle}deg)`,
        },
        {
          transform: `translateZ(${-depth}px) ` + `rotateY(${endAngle}deg)`,
        },
      ]);

      /* Outgoing face */

      if (surfaces[selectedIndex]) {
        animate(surfaces[selectedIndex], [
          {
            filter: 'blur(0px)',
            opacity: 1,
          },
          {
            filter: 'blur(4px)',
            opacity: 0.65,
          },
        ]);
      }

      /* Incoming face */

      if (surfaces[nextIndex]) {
        animate(surfaces[nextIndex], [
          {
            filter: 'blur(4px)',
            opacity: 0.65,
          },
          {
            filter: 'blur(0px)',
            opacity: 1,
          },
        ]);
      }

      await Promise.allSettled(animations.map((animation) => animation.finished));
    } catch {
      /*
       * The selected face remains usable
       * if animation fails.
       */
    } finally {
      cleanup();
    }
  }

  /* ========================================
     CUBE INTERFACE
     ======================================== */

  return (
    <div className="cube-view">
      <div
        className="cube-view__controls"
        role="group"
        aria-label="Choose view"
        style={{
          '--cube-view-index': selectedIndex,
        }}
      >
        {faces.map((face, index) => (
          <button
            key={face.id}
            type="button"
            className={selectedIndex === index ? 'is-active' : ''}
            aria-pressed={selectedIndex === index}
            onClick={() => void navigate(index)}
          >
            {face.label}
          </button>
        ))}

        <span className="cube-view__indicator" aria-hidden="true" />
      </div>

      <div ref={stageRef} className="cube-view__stage">
        <div ref={trackRef} className="cube-view__track">
          {faces.map((face, index) => (
            <section
              key={face.id}
              className={[
                'cube-view__face',

                index === 0 ? 'cube-view__face--front' : 'cube-view__face--right',

                selectedIndex === index ? 'is-active' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              aria-label={face.label}
              aria-hidden={selectedIndex !== index}
              inert={selectedIndex !== index}
            >
              <div className="cube-view__surface">{face.content}</div>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}

export default CubeView;
