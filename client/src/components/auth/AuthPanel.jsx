import AuthInput from './AuthInput.jsx';

function AuthPanel({ mode, active, onNavigate }) {
  const isLogin = mode === 'login';

  return (
    <section className="auth-panel" aria-labelledby={`${mode}-heading`}>
      <h1 id={`${mode}-heading`} className="auth-panel__title" tabIndex={-1}>
        {isLogin ? 'Welcome back.' : 'Create your account.'}
      </h1>

      <p className="auth-panel__subtitle">
        {isLogin ? 'Continue to Parallax.' : 'A private way to connect.'}
      </p>

      <form className="auth-form" onSubmit={(event) => event.preventDefault()}>
        <AuthInput
          id={`${mode}-username`}
          name="username"
          label="Username"
          placeholder={isLogin ? 'Enter username' : 'Choose a username'}
          autoComplete="username"
          glyph="first"
          disabled={!active}
        />

        <AuthInput
          id={`${mode}-password`}
          name="password"
          label="Password"
          type="password"
          placeholder={isLogin ? 'Enter password' : 'Create a password'}
          autoComplete={isLogin ? 'current-password' : 'new-password'}
          glyph="second"
          disabled={!active}
        />

        <button
          type="submit"
          className="auth-button auth-button--primary auth-form__submit"
          disabled
        >
          {isLogin ? 'Login' : 'Sign up'}
        </button>
      </form>

      <div className="auth-panel__switch">
        <span>{isLogin ? "Don't have an account?" : 'Already have an account?'}</span>

        <button
          type="button"
          className="auth-link"
          onClick={() => onNavigate(isLogin ? 'signup' : 'login')}
          disabled={!active}
        >
          {isLogin ? 'Sign up' : 'Login'}
        </button>
      </div>

      <button
        type="button"
        className="auth-link auth-panel__back"
        onClick={() => onNavigate('landing')}
        disabled={!active}
      >
        ← Back to Parallax
      </button>
    </section>
  );
}

export default AuthPanel;
