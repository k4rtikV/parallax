function getToken(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function getDuration(name, fallback) {
  const value = getToken(name);
  const number = parseFloat(value);

  if (!Number.isFinite(number) || number < 0) {
    return fallback;
  }

  return value.endsWith('ms') ? number : number * 1000;
}

function center(rect) {
  return {
    x: rect.left + rect.width / 2,
    y: rect.top + rect.height / 2,
  };
}

function position(x, y, angle = 0) {
  return `translate(${x}px, ${y}px) translate(-50%, -50%) rotate(${angle}deg)`;
}

/* ========================================
   ELEMENT GEOMETRY AND APPEARANCE
   ======================================== */

function isRectVisible(element, rect) {
  const tolerance = 1;

  if (rect.width <= 0 || rect.height <= 0) {
    return false;
  }

  if (
    rect.left < -tolerance ||
    rect.top < -tolerance ||
    rect.right > document.documentElement.clientWidth + tolerance ||
    rect.bottom > document.documentElement.clientHeight + tolerance
  ) {
    return false;
  }

  let parent = element.parentElement;

  while (parent) {
    const styles = getComputedStyle(parent);
    const bounds = parent.getBoundingClientRect();

    const clipsX = /hidden|clip|auto|scroll/.test(styles.overflowX);

    const clipsY = /hidden|clip|auto|scroll/.test(styles.overflowY);

    const left = bounds.left + parent.clientLeft;
    const top = bounds.top + parent.clientTop;
    const right = left + parent.clientWidth;
    const bottom = top + parent.clientHeight;

    if (clipsX && (rect.left < left - tolerance || rect.right > right + tolerance)) {
      return false;
    }

    if (clipsY && (rect.top < top - tolerance || rect.bottom > bottom + tolerance)) {
      return false;
    }

    parent = parent.parentElement;
  }

  return true;
}

export function captureBrandElements(elements) {
  if (!elements.every(Boolean)) {
    return null;
  }

  const snapshots = elements.map((element) => {
    const rect = element.getBoundingClientRect();
    const styles = getComputedStyle(element);

    return {
      rect,
      visible: isRectVisible(element, rect),

      appearance: {
        backgroundColor: styles.backgroundColor,
        borderColor: styles.borderTopColor,
        borderRadius: styles.borderRadius,
        opacity: styles.opacity,
      },
    };
  });

  return snapshots.every((snapshot) => snapshot.visible) ? snapshots : null;
}

export function canAnimate() {
  return (
    typeof Element.prototype.animate === 'function' &&
    !window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

/* ========================================
   LAVENDER GLYPH TRANSFORMATION
   ======================================== */

function createGlyphKeyframes(vertical, horizontal, index) {
  const start = center(vertical.rect);
  const end = center(horizontal.rect);

  const rotation = index === 0 ? -90 : 90;
  const primary = getToken('--color-primary');

  const original = {
    width: `${vertical.rect.height}px`,
    height: `${vertical.rect.width}px`,
    backgroundColor: primary,
    borderColor: primary,
    borderRadius: '0px',
    opacity: 1,
  };

  return [
    {
      ...original,
      offset: 0,
      transform: position(start.x, start.y, rotation),
      easing: 'ease-in-out',
    },
    {
      ...original,
      offset: 0.3,
      transform: position(start.x, start.y),
      easing: 'ease-in-out',
    },
    {
      ...original,
      offset: 0.72,
      transform: position(end.x, end.y),
      width: `${horizontal.rect.width}px`,
      borderRadius: '2px',
      easing: 'ease-out',
    },
    {
      offset: 1,
      transform: position(end.x, end.y),
      width: `${horizontal.rect.width}px`,
      height: `${horizontal.rect.height}px`,
      ...horizontal.appearance,
    },
  ];
}

/* ========================================
   CONTINUOUS UNDERSCORE TRANSFORMATION
   ======================================== */

function createUnderscoreKeyframes(underscore, button) {
  const start = center(underscore.rect);
  const end = center(button.rect);

  const originalColor = getToken('--color-text');

  return [
    {
      offset: 0,

      transform: position(start.x, start.y),

      width: `${underscore.rect.width}px`,
      height: `${underscore.rect.height}px`,

      backgroundColor: originalColor,
      borderColor: originalColor,
      borderRadius: '0px',

      opacity: 1,
    },

    /*
     * Preserve the white colour during the
     * initial movement.
     *
     * Only colour is specified here.
     * Position and dimensions continue
     * interpolating without interruption.
     */

    {
      offset: 0.35,
      backgroundColor: originalColor,
      borderColor: originalColor,
    },

    {
      offset: 1,

      transform: position(end.x, end.y),

      width: `${button.rect.width}px`,
      height: `${button.rect.height}px`,

      ...button.appearance,
    },
  ];
}

/* ========================================
   THREE-ELEMENT BRAND MORPH
   ======================================== */

export async function morphBrandGlyphs(sourceSnapshots, targets, reverse = false) {
  if (!sourceSnapshots || sourceSnapshots.length !== 3) {
    return;
  }

  const targetSnapshots = captureBrandElements(targets);

  if (!targetSnapshots || targetSnapshots.length !== 3) {
    return;
  }

  const duration = getDuration('--duration-brand', 750);

  const animations = [];
  const overlays = [];
  const hiddenTargets = [];

  function cancel() {
    animations.forEach((animation) => animation.cancel());
  }

  window.addEventListener('resize', cancel);
  window.addEventListener('scroll', cancel, true);

  window.visualViewport?.addEventListener('resize', cancel);

  try {
    targets.forEach((target, index) => {
      const source = sourceSnapshots[index];
      const destination = targetSnapshots[index];

      const brand = reverse ? destination : source;
      const form = reverse ? source : destination;

      const isUnderscore = index === 2;

      const keyframes = isUnderscore
        ? createUnderscoreKeyframes(brand, form)
        : createGlyphKeyframes(brand, form, index);

      hiddenTargets.push({
        element: target,
        visibility: target.style.visibility,
      });

      target.style.visibility = 'hidden';

      const overlay = document.createElement('div');

      overlay.className = 'brand-morph-overlay';
      overlay.setAttribute('aria-hidden', 'true');

      document.body.appendChild(overlay);
      overlays.push(overlay);

      /*
       * The lavender glyphs retain their
       * existing staged rotation.
       *
       * The underscore uses one continuous,
       * symmetric easing curve across its
       * entire animation.
       */

      const animation = overlay.animate(keyframes, {
        duration,

        easing: isUnderscore ? 'cubic-bezier(0.42, 0, 0.58, 1)' : 'linear',

        fill: 'both',

        direction: reverse ? 'reverse' : 'normal',
      });

      animation.finished.catch(() => {});

      animations.push(animation);
    });

    await Promise.allSettled(animations.map((animation) => animation.finished));
  } finally {
    window.removeEventListener('resize', cancel);
    window.removeEventListener('scroll', cancel, true);

    window.visualViewport?.removeEventListener('resize', cancel);

    cancel();

    overlays.forEach((overlay) => overlay.remove());

    hiddenTargets.forEach(({ element, visibility }) => {
      element.style.visibility = visibility;
    });
  }
}

/* ========================================
   AUTHENTICATION CUBE ROTATION
   ======================================== */

export async function rotateAuthCube(stage, from, to) {
  const track = stage.querySelector('.auth-cube__track');

  if (!track) return;

  const width = stage.getBoundingClientRect().width;

  if (width <= 0) return;

  const depth = width / 2;
  const duration = getDuration('--duration-cube', 500);

  const startAngle = from === 'login' ? 0 : -90;
  const endAngle = to === 'login' ? 0 : -90;

  let animation;

  function cancel() {
    animation?.cancel();
  }

  window.addEventListener('resize', cancel);

  stage.style.setProperty('--cube-depth', `${depth}px`);
  stage.classList.add('is-rotating');

  try {
    animation = track.animate(
      [
        {
          transform: `translateZ(${-depth}px) rotateY(${startAngle}deg)`,
        },
        {
          transform: `translateZ(${-depth}px) rotateY(${endAngle}deg)`,
        },
      ],
      {
        duration,
        easing: 'cubic-bezier(0.65, 0, 0.35, 1)',
        fill: 'both',
      },
    );

    await animation.finished;
  } catch (error) {
    if (error.name !== 'AbortError') {
      throw error;
    }
  } finally {
    window.removeEventListener('resize', cancel);

    cancel();

    stage.classList.remove('is-rotating');
    stage.style.removeProperty('--cube-depth');
  }
}
