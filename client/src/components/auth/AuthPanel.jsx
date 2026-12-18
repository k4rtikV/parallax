import { useContext, useRef, useState } from 'react';

import {
  AUTH_LIMITS,
  usernameSchema,
  loginPasswordSchema,
  signupPasswordSchema,
  loginSchema,
  signupSchema,
} from '@parallax/shared';

import AuthInput from './AuthInput.jsx';
import PasswordVisibility from './PasswordVisibility.jsx';
import PasswordRequirements from './PasswordRequirements.jsx';
import ParallaxWordmark from '../branding/ParallaxWordmark.jsx';

import AuthFlowContext from '../../context/AuthFlowContext.js';

import './AuthValidation.css';

const PREFIX = AUTH_LIMITS.USERNAME_PREFIX;

function AuthPanel({ mode, active, onNavigate }) {
  const isLogin = mode === 'login';

  const authenticate = useContext(AuthFlowContext);

  const submissionLock = useRef(false);

  const [username, setUsername] = useState(PREFIX);
  const [password, setPassword] = useState('');
  const [usernameTouched, setUsernameTouched] = useState(false);
  const [passwordTouched, setPasswordTouched] = useState(false);
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState('');
  const [usernameUnavailable, setUsernameUnavailable] = useState(false);

  const schema = isLogin ? loginSchema : signupSchema;

  const passwordSchema = isLogin ? loginPasswordSchema : signupPasswordSchema;

  const usernameResult = usernameSchema.safeParse(username);

  const passwordResult = passwordSchema.safeParse(password);

  const formResult = schema.safeParse({
    username,
    password,
  });

  const usernameError = usernameUnavailable
    ? 'This username is unavailable.'
    : usernameTouched && !usernameResult.success
      ? usernameResult.error.issues[0].message
      : '';

  const passwordError =
    passwordTouched && !passwordResult.success ? passwordResult.error.issues[0].message : '';

  const usernameValid = usernameTouched && usernameResult.success && !usernameUnavailable;

  const passwordValid = passwordTouched && passwordResult.success;

  const disabled = !active || pending;

  function resetForm() {
    setUsername(PREFIX);
    setPassword('');
    setUsernameTouched(false);
    setPasswordTouched(false);
    setPasswordVisible(false);
    setStatus('');
    setUsernameUnavailable(false);
  }

  function handleUsernameChange(event) {
    const value = event.target.value.trimStart();

    setUsername(value.startsWith(PREFIX) ? value : `${PREFIX}${value}`);

    setUsernameTouched(true);
    setUsernameUnavailable(false);
    setStatus('');
  }

  function handlePasswordChange(event) {
    setPassword(event.target.value);
    setPasswordTouched(true);
    setStatus('');
  }

  async function handleSubmit(event) {
    event.preventDefault();

    if (disabled || submissionLock.current || typeof authenticate !== 'function') {
      return;
    }

    setUsernameTouched(true);
    setPasswordTouched(true);

    const result = schema.safeParse({
      username,
      password,
    });

    if (!result.success) return;

    submissionLock.current = true;

    setPending(true);
    setStatus('');

    try {
      await authenticate(mode, result.data);
    } catch (error) {
      setPassword('');
      setPasswordVisible(false);
      setPasswordTouched(false);

      if (!isLogin && error.code === 'USERNAME_UNAVAILABLE') {
        setUsernameUnavailable(true);
        setStatus('');
      } else {
        setStatus(error.message || 'Authentication could not be completed.');
      }
    } finally {
      submissionLock.current = false;
      setPending(false);
    }
  }

  return (
    <section className="auth-panel auth-panel--validated" aria-labelledby={`${mode}-heading`}>
      <header className="auth-panel__header">
        <h1 id={`${mode}-heading`} className="auth-panel__title" tabIndex={-1}>
          {isLogin ? 'Welcome back.' : 'Create your account.'}
        </h1>

        <p className="auth-panel__subtitle">
          {isLogin ? 'Continue to Parallax.' : 'A private way to connect.'}
        </p>
        <div className="auth-form__status auth-form__status--live" role="status" aria-live="polite">
          {status}
        </div>
      </header>

      <div className="auth-panel__body">
        <form
          className="auth-form"
          onSubmit={handleSubmit}
          onReset={resetForm}
          aria-busy={pending}
          noValidate
        >
          <AuthInput
            id={`${mode}-username`}
            name="username"
            label="Username"
            placeholder="_username"
            autoComplete="username"
            glyph="first"
            disabled={disabled}
            value={username}
            onChange={handleUsernameChange}
            onBlur={() => setUsernameTouched(true)}
            error={usernameError}
            valid={usernameValid}
            feedback={
              usernameValid
                ? 'Valid username format'
                : 'One leading underscore; no other underscores.'
            }
          />

          <div className="auth-password-group">
            <AuthInput
              id={`${mode}-password`}
              name="password"
              label="Password"
              type={passwordVisible ? 'text' : 'password'}
              placeholder={isLogin ? 'Enter password' : 'Create a password'}
              autoComplete={isLogin ? 'current-password' : 'new-password'}
              glyph="second"
              disabled={disabled}
              value={password}
              onChange={handlePasswordChange}
              onBlur={() => setPasswordTouched(true)}
              error={passwordError}
              valid={passwordValid}
              trailingAction={
                <PasswordVisibility
                  visible={passwordVisible}
                  onToggle={() => setPasswordVisible((current) => !current)}
                  disabled={disabled}
                />
              }
            />

            <div className="password-requirements-slot" aria-hidden={isLogin ? true : undefined}>
              {!isLogin && <PasswordRequirements password={password} />}
            </div>
          </div>

          <button
            type="submit"
            className="auth-button auth-button--primary auth-form__submit"
            disabled={disabled || !formResult.success}
          >
            {pending
              ? isLogin
                ? 'Signing in…'
                : 'Creating account…'
              : isLogin
                ? 'Login'
                : 'Sign up'}
          </button>
        </form>
      </div>

      <footer className="auth-panel__navigation">
        <div className="auth-panel__switch">
          <span>{isLogin ? "Don't have an account?" : 'Already have an account?'}</span>

          <button
            type="button"
            className="auth-link"
            onClick={() => onNavigate(isLogin ? 'signup' : 'login')}
            disabled={disabled}
          >
            {isLogin ? 'Sign up' : 'Login'}
          </button>
        </div>

        <button
          type="button"
          className="auth-link auth-panel__back"
          onClick={() => onNavigate('landing')}
          disabled={disabled}
        >
          ← Back to <ParallaxWordmark variant="inline" />
        </button>
      </footer>
    </section>
  );
}

export default AuthPanel;
