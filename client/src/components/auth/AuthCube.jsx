import AuthPanel from './AuthPanel.jsx';

const AUTH_MODES = ['login', 'signup'];

function AuthCube({ screen, onNavigate }) {
  return (
    <div className="auth-cube">
      <div className="auth-cube__track">
        {AUTH_MODES.map((mode) => {
          const active = screen === mode;

          return (
            <div
              key={mode}
              className={[
                'auth-cube__face',
                `auth-cube__face--${mode}`,
                active ? 'is-active' : '',
              ].join(' ')}
              inert={!active}
              aria-hidden={!active}
            >
              <AuthPanel mode={mode} active={active} onNavigate={onNavigate} />
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default AuthCube;
