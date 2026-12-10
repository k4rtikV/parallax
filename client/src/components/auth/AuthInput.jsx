function AuthInput({
  id,
  name,
  label,
  type = 'text',
  placeholder,
  autoComplete,
  glyph,
  disabled = false,
  value,
  onChange,
  onBlur,
  error,
  valid = false,
  feedback,
  trailingAction,
}) {
  const feedbackId = `${id}-feedback`;

  const fieldClass = [
    'auth-field',
    'auth-field--validated',
    error ? 'auth-field--invalid' : '',
    valid ? 'auth-field--valid' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={fieldClass}>
      <label htmlFor={id} className="auth-field__label">
        {label}
      </label>

      <div className="auth-field__container">
        <span className={`auth-field__outline brand-glyph--${glyph}`} aria-hidden="true" />

        <input
          id={id}
          name={name}
          type={type}
          value={value}
          onChange={onChange}
          onBlur={onBlur}
          placeholder={placeholder}
          autoComplete={autoComplete}
          disabled={disabled}
          required
          aria-invalid={Boolean(error)}
          aria-describedby={feedbackId}
          className={['auth-field__input', trailingAction ? 'auth-field__input--with-action' : '']
            .filter(Boolean)
            .join(' ')}
        />

        {trailingAction && <div className="auth-field__action">{trailingAction}</div>}
      </div>

      <div id={feedbackId} className="auth-field__feedback" aria-live="polite">
        {error || feedback || ''}
      </div>
    </div>
  );
}

export default AuthInput;
