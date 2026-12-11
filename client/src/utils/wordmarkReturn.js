const DURATION = 750;

const EASING = 'cubic-bezier(0.42, 0, 0.58, 1)';

const MOTION_QUERY = '(prefers-reduced-motion: reduce)';

/* ========================================
   WORDMARK GEOMETRY
   ======================================== */

export function captureWordmark(element) {
  if (!element?.isConnected) {
    return null;
  }

  const rect = element.getBoundingClientRect();

  if (rect.width <= 0 || rect.height <= 0) {
    return null;
  }

  return {
    width: rect.width,
    height: rect.height,

    centerX: rect.left + rect.width / 2,

    centerY: rect.top + rect.height / 2,
  };
}

/* ========================================
   TOPBAR TO LANDING WORDMARK
   ======================================== */

export function animateWordmarkReturn(source, wrapper) {
  if (!source || !wrapper?.isConnected || typeof wrapper.animate !== 'function') {
    return null;
  }

  const media = window.matchMedia(MOTION_QUERY);

  if (media.matches) {
    return null;
  }

  const destination = captureWordmark(wrapper.firstElementChild);

  const origin = captureWordmark(wrapper);

  if (!destination || !origin) {
    return null;
  }

  /*
   * Use uniform scaling to preserve
   * the wordmark's original proportions.
   */

  const scale = source.width / destination.width;

  if (!Number.isFinite(scale) || scale <= 0) {
    return null;
  }

  /*
   * Calculate the translation after
   * accounting for the transform origin.
   */

  const scaledCenterX = origin.centerX + (destination.centerX - origin.centerX) * scale;

  const scaledCenterY = origin.centerY + (destination.centerY - origin.centerY) * scale;

  const deltaX = source.centerX - scaledCenterX;

  const deltaY = source.centerY - scaledCenterY;

  let animation;

  try {
    animation = wrapper.animate(
      [
        {
          transform: `translate(${deltaX}px, ${deltaY}px) ` + `scale(${scale})`,
        },

        {
          transform: 'translate(0px, 0px) scale(1)',
        },
      ],
      {
        duration: DURATION,

        easing: EASING,

        fill: 'both',
      },
    );
  } catch {
    return null;
  }

  let cleaned = false;

  /* ========================================
     INTERRUPTION CLEANUP
     ======================================== */

  function cleanup() {
    if (cleaned) return;

    cleaned = true;

    window.removeEventListener('resize', cleanup);

    window.removeEventListener('scroll', cleanup, true);

    window.visualViewport?.removeEventListener('resize', cleanup);

    window.visualViewport?.removeEventListener('scroll', cleanup);

    media.removeEventListener('change', cleanup);

    animation.cancel();
  }

  window.addEventListener('resize', cleanup);

  window.addEventListener('scroll', cleanup, true);

  window.visualViewport?.addEventListener('resize', cleanup);

  window.visualViewport?.addEventListener('scroll', cleanup);

  media.addEventListener('change', cleanup);

  const finished = animation.finished
    .then(
      () => true,
      () => false,
    )
    .finally(cleanup);

  return {
    finished,

    cancel: cleanup,
  };
}
