import { useLayoutEffect, useRef } from 'react';

const COMPACT_HEIGHT = 520;
const VERY_SHORT_HEIGHT = 340;

function useShellViewport() {
  const shellRef = useRef(null);

  useLayoutEffect(() => {
    const shell = shellRef.current;

    if (!shell) return;

    const viewport = window.visualViewport;

    let frame = null;

    function updateViewport() {
      frame = null;

      /*
       * Do not resize the application to compensate
       * for intentional pinch zoom.
       */

      const normalScale = viewport && Math.abs(viewport.scale - 1) < 0.01;

      const validViewport = normalScale && Number.isFinite(viewport.height) && viewport.height > 0;

      const availableHeight = validViewport ? Math.round(viewport.height) : window.innerHeight;

      if (validViewport) {
        const offsetTop = Math.max(0, Math.round(viewport.offsetTop));

        shell.style.setProperty('--shell-viewport-height', `${availableHeight}px`);

        shell.style.setProperty('--shell-viewport-top', `${offsetTop}px`);
      } else {
        /*
         * Fall back to the CSS viewport units.
         */

        shell.style.removeProperty('--shell-viewport-height');

        shell.style.removeProperty('--shell-viewport-top');
      }

      shell.dataset.compactHeight = String(availableHeight <= COMPACT_HEIGHT);

      shell.dataset.veryShortHeight = String(availableHeight <= VERY_SHORT_HEIGHT);
    }

    function scheduleUpdate() {
      if (frame !== null) return;

      frame = window.requestAnimationFrame(updateViewport);
    }

    window.addEventListener('resize', scheduleUpdate);

    viewport?.addEventListener('resize', scheduleUpdate);

    viewport?.addEventListener('scroll', scheduleUpdate);

    updateViewport();

    return () => {
      if (frame !== null) {
        window.cancelAnimationFrame(frame);
      }

      window.removeEventListener('resize', scheduleUpdate);

      viewport?.removeEventListener('resize', scheduleUpdate);

      viewport?.removeEventListener('scroll', scheduleUpdate);

      shell.style.removeProperty('--shell-viewport-height');

      shell.style.removeProperty('--shell-viewport-top');

      delete shell.dataset.compactHeight;
      delete shell.dataset.veryShortHeight;
    };
  }, []);

  return shellRef;
}

export default useShellViewport;
