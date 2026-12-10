import './ParallaxWordmark.css';

function ParallaxWordmark({ variant = 'hero' }) {
  if (variant === 'inline') {
    return (
      <span className="wordmark-inline">
        <span>_para</span>

        <span className="wordmark-inline__accent">ll</span>

        <span>ax</span>
      </span>
    );
  }

  return (
    <h1 className="wordmark wordmark--hero" aria-label="Parallax">
      <span className="wordmark__underscore" aria-hidden="true" />

      <span aria-hidden="true">para</span>

      <span className="wordmark__glyph brand-glyph--first" aria-hidden="true" />

      <span className="wordmark__glyph brand-glyph--second" aria-hidden="true" />

      <span aria-hidden="true">ax</span>
    </h1>
  );
}

export default ParallaxWordmark;
