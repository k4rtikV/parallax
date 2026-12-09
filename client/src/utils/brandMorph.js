function getToken(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function getDuration(name, fallback) {
  const value = getToken(name);
  const number = parseFloat(value);

  if (!Number.isFinite(number)) return fallback;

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

function createKeyframes(vertical, horizontal, index) {
  const start = center(vertical);
  const end = center(horizontal);

  const rotation = index === 0 ? -90 : 90;

  const primary = getToken('--color-primary');
  const surface = getToken('--color-surface');
  const border = getToken('--color-primary-border');
  const radius = getToken('--radius-sm');

  const original = {
    width: `${vertical.height}px`,
    height: `${vertical.width}px`,
    backgroundColor: primary,
    borderColor: primary,
    borderRadius: '0px',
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
      width: `${horizontal.width}px`,
      borderRadius: '2px',
      easing: 'ease-out',
    },
    {
      offset: 1,
      transform: position(end.x, end.y),
      width: `${horizontal.width}px`,
      height: `${horizontal.height}px`,
      backgroundColor: surface,
      borderColor: border,
      borderRadius: radius,
    },
  ];
}

export function canAnimate() {
  return (
    typeof Element.prototype.animate === 'function' &&
    !window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

export async function morphBrandGlyphs(sourceRects, targets, reverse = false) {
  const duration = getDuration('--duration-brand', 750);

  const animations = [];
  const overlays = [];
  const hiddenTargets = [];

  function cancel() {
    animations.forEach((animation) => animation.cancel());
  }

  window.addEventListener('resize', cancel);

  try {
    targets.forEach((target, index) => {
      const destination = target.getBoundingClientRect();
      const source = sourceRects[index];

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

      const vertical = reverse ? destination : source;
      const horizontal = reverse ? source : destination;

      const animation = overlay.animate(createKeyframes(vertical, horizontal, index), {
        duration,
        fill: 'both',
        direction: reverse ? 'reverse' : 'normal',
      });

      animation.finished.catch(() => {});
      animations.push(animation);
    });

    await Promise.allSettled(animations.map((animation) => animation.finished));
  } finally {
    window.removeEventListener('resize', cancel);

    cancel();

    overlays.forEach((overlay) => overlay.remove());

    hiddenTargets.forEach(({ element, visibility }) => {
      element.style.visibility = visibility;
    });
  }
}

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
