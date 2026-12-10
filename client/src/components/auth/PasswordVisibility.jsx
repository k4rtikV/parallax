function PasswordVisibility({ visible, onToggle, disabled }) {
  return (
    <button
      type="button"
      className="password-visibility"
      onClick={onToggle}
      disabled={disabled}
      aria-label={visible ? 'Hide password' : 'Show password'}
      title={visible ? 'Hide password' : 'Show password'}
    >
      <svg
        width="19"
        height="19"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z" />

        <circle cx="12" cy="12" r="3" />

        {visible && <path d="M3 3l18 18" />}
      </svg>
    </button>
  );
}

export default PasswordVisibility;
