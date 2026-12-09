function AuthInput({
  id,
  name,
  label,
  type = 'text',
  placeholder,
  autoComplete,
  glyph,
  disabled = false,
}) {
  return (
    <div className="auth-field">
      <label htmlFor={id} className="auth-field__label">
        {label}
      </label>

      <div className="auth-field__container">
        <span className={`auth-field__outline brand-glyph--${glyph}`} aria-hidden="true" />

        <input
          id={id}
          name={name}
          type={type}
          placeholder={placeholder}
          autoComplete={autoComplete}
          className="auth-field__input"
          disabled={disabled}
        />
      </div>
    </div>
  );
}

export default AuthInput;
