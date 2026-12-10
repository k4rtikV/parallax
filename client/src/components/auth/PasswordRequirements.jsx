import { AUTH_LIMITS } from '@parallax/shared';

function PasswordRequirements({ password }) {
  const length = Array.from(password).length;

  const minimum = AUTH_LIMITS.PASSWORD_MIN;
  const maximum = AUTH_LIMITS.PASSWORD_MAX;

  const progress = Math.min(length / minimum, 1);
  const filledSegments = Math.floor(progress * 5);

  const meetsLength = length >= minimum && length <= maximum;

  return (
    <div className="password-requirements">
      <div className="password-requirements__meter" aria-hidden="true">
        {Array.from({ length: 5 }, (_, index) => (
          <span
            key={index}
            className={[
              'password-requirements__segment',
              index < filledSegments ? 'is-filled' : '',
              meetsLength ? 'is-complete' : '',
            ]
              .filter(Boolean)
              .join(' ')}
          />
        ))}
      </div>

      <div className="password-requirements__details">
        <span>
          {length > maximum
            ? 'Maximum length exceeded'
            : meetsLength
              ? 'Length requirement met'
              : `Minimum ${minimum} characters`}
        </span>

        <span>
          {length}/{minimum}
        </span>
      </div>
    </div>
  );
}

export default PasswordRequirements;
