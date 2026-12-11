const MORPH_DURATION = 450;

const MORPH_EASING = 'cubic-bezier(0.42, 0, 0.58, 1)';

const MOTION_QUERY = '(prefers-reduced-motion: reduce)';

/* ========================================
   MOTION SUPPORT
   ======================================== */

function canAnimate(root) {
  const shell = root?.closest('.app-shell');

  return (
    typeof Element.prototype.animate === 'function' &&
    !window.matchMedia(MOTION_QUERY).matches &&
    shell?.dataset.motion !== 'off'
  );
}

/* ========================================
   GEOMETRY VALIDATION
   ======================================== */

function isVisible(element, rect) {
  if (rect.width <= 0 || rect.height <= 0) {
    return false;
  }

  if (
    rect.left < -1 ||
    rect.top < -1 ||
    rect.right > document.documentElement.clientWidth + 1 ||
    rect.bottom > document.documentElement.clientHeight + 1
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

    if (clipsX && (rect.left < left - 1 || rect.right > right + 1)) {
      return false;
    }

    if (clipsY && (rect.top < top - 1 || rect.bottom > bottom + 1)) {
      return false;
    }

    parent = parent.parentElement;
  }

  return true;
}

/* ========================================
   CAPTURE DISCOVERY ELEMENTS
   ======================================== */

export function captureDiscoveryElements(root, expanded) {
  if (!root || !canAnimate(root)) {
    return null;
  }

  const elements = expanded
    ? [
        {
          element: root.querySelector('.user-discovery__input'),

          surface: root.querySelector('.user-discovery__outline'),
        },
        {
          element: root.querySelector('.user-discovery__submit'),
        },
      ]
    : [
        {
          element: root.querySelector('.new-conversation-plus__vertical'),
        },
        {
          element: root.querySelector('.new-conversation-plus__horizontal'),
        },
      ];

  if (elements.some(({ element, surface }) => !element || surface === null)) {
    return null;
  }

  const snapshots = elements.map(({ element, surface = element }) => {
    const rect = surface.getBoundingClientRect();

    const styles = getComputedStyle(surface);

    return {
      element,
      rect,

      visible: isVisible(element, rect),

      appearance: {
        backgroundColor: styles.backgroundColor,

        borderColor: styles.borderTopColor,

        borderWidth: styles.borderTopWidth,

        borderRadius: styles.borderRadius,

        opacity: styles.opacity,
      },
    };
  });

  return snapshots.every(({ visible }) => visible) ? snapshots : null;
}

/* ========================================
   CONTINUOUS TRANSFORMATION
   ======================================== */

function position(rect, rotation = 0) {
  const x = rect.left + rect.width / 2;
  const y = rect.top + rect.height / 2;

  return `translate(${x}px, ${y}px) ` + `translate(-50%, -50%) ` + `rotate(${rotation}deg)`;
}

function createKeyframes(plus, destination, index) {
  const rotates = index === 0;

  return [
    {
      transform: position(plus.rect, rotates ? 90 : 0),

      width: `${rotates ? plus.rect.height : plus.rect.width}px`,

      height: `${rotates ? plus.rect.width : plus.rect.height}px`,

      ...plus.appearance,
    },

    {
      transform: position(destination.rect),

      width: `${destination.rect.width}px`,

      height: `${destination.rect.height}px`,

      ...destination.appearance,
    },
  ];
}

/* ========================================
   PLUS TO DISCOVERY MORPH
   ======================================== */

export function morphDiscoveryElements(sources, targets, reverse = false) {
  if (!sources || !targets || sources.length !== 2 || targets.length !== 2) {
    return null;
  }

  const root = targets[0].element.closest('.chat-workspace');

  if (!root || !canAnimate(root)) {
    return null;
  }

  const shell = root.closest('.app-shell');

  const page = root.closest('.shell-chat-page');

  const media = window.matchMedia(MOTION_QUERY);

  const animations = [];
  const overlays = [];
  const hiddenTargets = [];

  let cleaned = false;
  let observer = null;

  /* ========================================
     IMMEDIATE CLEANUP
     ======================================== */

  function cleanup() {
    if (cleaned) return;

    cleaned = true;

    observer?.disconnect();

    window.removeEventListener('resize', cleanup);

    window.removeEventListener('scroll', cleanup, true);

    window.visualViewport?.removeEventListener('resize', cleanup);

    media.removeEventListener('change', cleanup);

    animations.forEach((animation) => {
      animation.cancel();
    });

    overlays.forEach((overlay) => {
      overlay.remove();
    });

    hiddenTargets.forEach(({ element, visibility }) => {
      element.style.visibility = visibility;
    });
  }

  /* ========================================
     INTERRUPTION MONITORING
     ======================================== */

  window.addEventListener('resize', cleanup);

  window.addEventListener('scroll', cleanup, true);

  window.visualViewport?.addEventListener('resize', cleanup);

  media.addEventListener('change', cleanup);

  /*
   * CSS cannot cancel fixed animation
   * overlays appended to document.body.
   *
   * Monitor the shell's motion preference
   * and the conversation page's visibility.
   */

  if (typeof MutationObserver !== 'undefined') {
    observer = new MutationObserver(() => {
      if (!root.isConnected || page?.hidden || !canAnimate(root)) {
        cleanup();
      }
    });

    if (shell) {
      observer.observe(shell, {
        attributes: true,

        attributeFilter: ['data-motion'],
      });
    }

    if (page) {
      observer.observe(page, {
        attributes: true,

        attributeFilter: ['hidden'],
      });
    }
  }

  /* ========================================
     START TRANSFORMATION
     ======================================== */

  try {
    targets.forEach((target, index) => {
      const source = sources[index];

      const plus = reverse ? target : source;

      const destination = reverse ? source : target;

      hiddenTargets.push({
        element: target.element,

        visibility: target.element.style.visibility,
      });

      target.element.style.visibility = 'hidden';

      const overlay = document.createElement('div');

      overlay.className = 'conversation-morph-overlay';

      overlay.setAttribute('aria-hidden', 'true');

      document.body.appendChild(overlay);

      overlays.push(overlay);

      const animation = overlay.animate(createKeyframes(plus, destination, index), {
        duration: MORPH_DURATION,

        easing: MORPH_EASING,

        fill: 'both',

        direction: reverse ? 'reverse' : 'normal',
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
