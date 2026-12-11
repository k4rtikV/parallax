import { useEffect } from 'react';

import './InlineNotice.css';

function NoticeIcon({ kind }) {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" />

      {kind === 'success' ? (
        <path d="m8 12 3 3 5-6" />
      ) : (
        <>
          <path d="M12 7v6" />
          <path d="M12 17h.01" />
        </>
      )}
    </svg>
  );
}

function InlineNotice({ notice, onDismiss }) {
  useEffect(() => {
    if (!notice || notice.kind !== 'success') {
      return;
    }

    const timeout = window.setTimeout(onDismiss, 4000);

    return () => {
      window.clearTimeout(timeout);
    };
  }, [notice, onDismiss]);

  return (
    <>
      <div className="inline-notice__live" role="status" aria-live="polite" aria-atomic="true">
        {notice?.kind === 'success' ? `${notice.title}. ${notice.message}` : ''}
      </div>

      <div className="inline-notice__live" role="alert" aria-atomic="true">
        {notice?.kind === 'error' ? `${notice.title}. ${notice.message}` : ''}
      </div>

      {notice && (
        <div className={`inline-notice inline-notice--${notice.kind}`}>
          <span className="inline-notice__icon">
            <NoticeIcon kind={notice.kind} />
          </span>

          <div className="inline-notice__content">
            <strong>{notice.title}</strong>

            {notice.message && <p>{notice.message}</p>}
          </div>

          <button
            type="button"
            className="inline-notice__dismiss"
            aria-label="Dismiss notification"
            title="Dismiss notification"
            onClick={onDismiss}
          >
            <svg
              width="17"
              height="17"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              aria-hidden="true"
            >
              <path d="m6 6 12 12M18 6 6 18" />
            </svg>
          </button>
        </div>
      )}
    </>
  );
}

export default InlineNotice;
