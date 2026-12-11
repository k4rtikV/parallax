const DURATION = 750;

const EASING = 'cubic-bezier(0.42, 0, 0.58, 1)';

const MOTION_QUERY = '(prefers-reduced-motion: reduce)';

/* ========================================
   MOTION SUPPORT
   ======================================== */

export function canAnimateShell() {
  return (
    typeof Element.prototype.animate === 'function' && !window.matchMedia(MOTION_QUERY).matches
  );
}

/* ========================================
   GEOMETRY AND SURFACE CAPTURE
   ======================================== */

export function captureShellSurfaces(elements) {
  if (elements.length < 2 || elements.length > 3 || elements.some((element) => !element)) {
    return null;
  }

  const viewport = window.visualViewport;

  const viewportWidth = viewport?.width ?? window.innerWidth;

  const viewportHeight = viewport?.height ?? window.innerHeight;

  const viewportLeft = viewport?.offsetLeft ?? 0;

  const viewportTop = viewport?.offsetTop ?? 0;

  const snapshots = elements.map((element) => {
    const rect = element.getBoundingClientRect();

    const styles = getComputedStyle(element);

    const visible =
      element.isConnected &&
      styles.visibility !== 'hidden' &&
      rect.width > 0 &&
      rect.height > 0 &&
      rect.left >= viewportLeft - 1 &&
      rect.top >= viewportTop - 1 &&
      rect.right <= viewportLeft + viewportWidth + 1 &&
      rect.bottom <= viewportTop + viewportHeight + 1;

    return {
      rect,
      visible,

      appearance: {
        backgroundColor: styles.backgroundColor,

        borderTopColor: styles.borderTopColor,
        borderRightColor: styles.borderRightColor,
        borderBottomColor: styles.borderBottomColor,
        borderLeftColor: styles.borderLeftColor,

        borderTopWidth: styles.borderTopWidth,
        borderRightWidth: styles.borderRightWidth,
        borderBottomWidth: styles.borderBottomWidth,
        borderLeftWidth: styles.borderLeftWidth,

        borderRadius: styles.borderRadius,

        opacity: styles.opacity,
      },
    };
  });

  return snapshots.every((snapshot) => snapshot.visible) ? snapshots : null;
}

/* ========================================
   ANIMATION KEYFRAMES
   ======================================== */

function createFrame(snapshot) {
  const { rect, appearance } = snapshot;

  return {
    left: `${rect.left}px`,
    top: `${rect.top}px`,

    width: `${rect.width}px`,
    height: `${rect.height}px`,

    ...appearance,
  };
}

/* ========================================
   BIDIRECTIONAL SURFACE TRANSFORMATION
   ======================================== */

export function morphShellSurfaces(sources, destinations) {
  if (
    !sources ||
    !destinations ||
    sources.length !== destinations.length ||
    sources.length < 2 ||
    sources.length > 3 ||
    !canAnimateShell()
  ) {
    return null;
  }

  const overlays = [];
  const animations = [];

  const media = window.matchMedia(MOTION_QUERY);

  let cleaned = false;

  /* ========================================
     IMMEDIATE CLEANUP
     ======================================== */

  function cleanup() {
    if (cleaned) return;

    cleaned = true;

    window.removeEventListener('resize', cleanup);

    window.removeEventListener('scroll', cleanup, true);

    window.visualViewport?.removeEventListener('resize', cleanup);

    window.visualViewport?.removeEventListener('scroll', cleanup);

    media.removeEventListener('change', cleanup);

    animations.forEach((animation) => {
      animation.cancel();
    });

    overlays.forEach((overlay) => {
      overlay.remove();
    });
  }

  /* ========================================
     INTERRUPTION MONITORING
     ======================================== */

  window.addEventListener('resize', cleanup);

  window.addEventListener('scroll', cleanup, true);

  window.visualViewport?.addEventListener('resize', cleanup);

  window.visualViewport?.addEventListener('scroll', cleanup);

  media.addEventListener('change', cleanup);

  /* ========================================
     START ANIMATIONS
     ======================================== */

  try {
    sources.forEach((source, index) => {
      const destination = destinations[index];

      const overlay = document.createElement('div');

      overlay.className = 'shell-morph-overlay';

      overlay.setAttribute('aria-hidden', 'true');

      document.body.appendChild(overlay);

      overlays.push(overlay);

      const animation = overlay.animate([createFrame(source), createFrame(destination)], {
        duration: DURATION,
        easing: EASING,
        fill: 'both',
      });

      animation.finished.catch(() => {});

      animations.push(animation);
    });
  } catch {
    cleanup();
    return null;
  }

  const finished = Promise.allSettled(animations.map((animation) => animation.finished)).finally(
    cleanup,
  );

  return {
    finished,
    cancel: cleanup,
  };
}
