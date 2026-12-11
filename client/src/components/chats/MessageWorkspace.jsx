import { useCallback, useLayoutEffect, useRef, useState } from 'react';

import {
  createEmptyDraft,
  formatFileSize,
  formatMessageTime,
  getMessagePreview,
  validateAttachment,
} from '../../utils/messageUtils.js';

import InlineNotice from '../feedback/InlineNotice.jsx';

import './MessageWorkspace.css';

const PREVIEW_USERNAME = '_actvt';

/* ========================================
   MESSAGE ICONS
   ======================================== */

function MessageIcon({ name, size = 18 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {name === 'attachment' && (
        <path d="m20 11-8.5 8.5a5 5 0 0 1-7-7l10-10a3 3 0 0 1 4.2 4.2l-10 10a1 1 0 0 1-1.4-1.4L16 7" />
      )}

      {name === 'send' && (
        <>
          <path d="m3 3 18 9-18 9 4-9-4-9Z" />
          <path d="M7 12h14" />
        </>
      )}

      {name === 'reply' && <path d="m10 5-7 7 7 7M3 12h11a7 7 0 0 1 7 7" />}

      {name === 'copy' && (
        <>
          <rect x="8" y="8" width="12" height="12" rx="2" />

          <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" />
        </>
      )}

      {name === 'delete' && <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v6M14 10v6" />}

      {name === 'close' && <path d="m6 6 12 12M18 6 6 18" />}

      {name === 'file' && (
        <>
          <path d="M6 3h8l4 4v14H6Z" />
          <path d="M14 3v5h4M9 13h6M9 16h6" />
        </>
      )}

      {name === 'down' && <path d="M12 4v16m-6-6 6 6 6-6" />}

      {name === 'chat' && (
        <>
          <path d="M20 11a8 8 0 0 1-8 8H4l2-4a8 8 0 1 1 14-4Z" />

          <path d="M8 10h8M8 14h5" />
        </>
      )}
    </svg>
  );
}

/* ========================================
   REUSABLE ATTACHMENT DISPLAY
   ======================================== */

function AttachmentCard({ attachment }) {
  return (
    <div className="message-attachment">
      <span className="message-attachment__icon">
        <MessageIcon name="file" size={23} />
      </span>

      <div className="message-attachment__details">
        <strong>{attachment.name}</strong>

        <span>
          {formatFileSize(attachment.size)}
          {' · Preview only'}
        </span>
      </div>
    </div>
  );
}

/* ========================================
   REPLY REFERENCE
   ======================================== */

function ReplyReference({ message }) {
  return (
    <div className="message-reply-reference">
      <strong>
        {message?.deleted ? 'Deleted message' : (message?.sender ?? 'Unavailable message')}
      </strong>

      <span>{message ? getMessagePreview(message) : 'Original message unavailable'}</span>
    </div>
  );
}

/* ========================================
   INDIVIDUAL MESSAGE
   ======================================== */

function MessageBubble({ message, messages, isGroup, onReply, onDelete, onCopy }) {
  const outgoing = message.sender === PREVIEW_USERNAME;

  const quoted = messages.find((item) => item.id === message.replyId);

  return (
    <article
      className={['message-row', outgoing ? 'is-outgoing' : 'is-incoming'].join(' ')}
      aria-label={`Message from ${message.sender}`}
    >
      <div className="message-bubble">
        {isGroup && !outgoing && <div className="message-bubble__sender">{message.sender}</div>}

        {!message.deleted && message.replyId && <ReplyReference message={quoted} />}

        {message.deleted ? (
          <p className="message-bubble__deleted">This message was deleted.</p>
        ) : (
          <>
            {message.text && <p className="message-bubble__text">{message.text}</p>}

            {message.attachment && <AttachmentCard attachment={message.attachment} />}
          </>
        )}

        <div className="message-bubble__time">
          <time dateTime={new Date(message.createdAt).toISOString()}>
            {formatMessageTime(message.createdAt)}
          </time>
        </div>
      </div>

      {!message.deleted && (
        <div className="message-actions" role="group" aria-label="Message actions">
          <button
            type="button"
            title="Reply"
            aria-label="Reply to message"
            onClick={() => onReply(message)}
          >
            <MessageIcon name="reply" />
          </button>

          {message.text && (
            <button
              type="button"
              title="Copy text"
              aria-label="Copy message text"
              onClick={() => onCopy(message.text)}
            >
              <MessageIcon name="copy" />
            </button>
          )}

          {outgoing && (
            <button
              type="button"
              className="message-actions__delete"
              title="Delete local message"
              aria-label="Delete local message"
              onClick={() => onDelete(message.id)}
            >
              <MessageIcon name="delete" />
            </button>
          )}
        </div>
      )}
    </article>
  );
}

/* ========================================
   MESSAGE COMPOSER
   ======================================== */

function MessageComposer({
  draft,
  messages,
  notice,
  onNotice,
  onDismissNotice,
  onDraftChange,
  onSend,
  textareaRef,
}) {
  const attachmentRef = useRef(null);

  const quoted = messages.find((message) => message.id === draft.replyId);

  const canSend = Boolean(draft.text.trim()) || Boolean(draft.attachment);

  useLayoutEffect(() => {
    const textarea = textareaRef.current;

    if (!textarea) return;

    textarea.style.height = 'auto';

    textarea.style.height = `${Math.min(textarea.scrollHeight, 144)}px`;
  }, [draft.text, textareaRef]);

  /* ========================================
     ATTACHMENT SELECTION
     ======================================== */

  function selectAttachment(event) {
    const file = event.target.files?.[0];

    event.target.value = '';

    if (!file) return;

    const error = validateAttachment(file);

    if (error) {
      onNotice({
        kind: 'error',
        title: 'Attachment too large',
        message: error,
      });

      return;
    }

    onDraftChange({
      attachment: {
        name: file.name,
        size: file.size,
      },
    });

    onNotice({
      kind: 'success',
      title: 'Attachment selected',
      message: 'Ready to add to your preview message.',
    });
  }

  function removeAttachment() {
    onDraftChange({
      attachment: null,
    });

    onDismissNotice();
  }

  function submitMessage() {
    if (!canSend) return;

    onSend();
  }

  return (
    <div className="message-composer-region">
      {/* Contextual notification */}

      <InlineNotice notice={notice} onDismiss={onDismissNotice} />

      {/* Reply context */}

      {draft.replyId && (
        <div className="composer-context">
          <ReplyReference message={quoted} />

          <button
            type="button"
            aria-label="Cancel reply"
            title="Cancel reply"
            onClick={() => onDraftChange({ replyId: null })}
          >
            <MessageIcon name="close" />
          </button>
        </div>
      )}

      {/* Attachment context */}

      {draft.attachment && (
        <div className="composer-context">
          <AttachmentCard attachment={draft.attachment} />

          <button
            type="button"
            aria-label="Remove selected attachment"
            title="Remove attachment"
            onClick={removeAttachment}
          >
            <MessageIcon name="close" />
          </button>
        </div>
      )}

      {/* Main composer */}

      <form
        className="message-composer"
        onSubmit={(event) => {
          event.preventDefault();
          submitMessage();
        }}
      >
        <input ref={attachmentRef} type="file" hidden onChange={selectAttachment} />

        <button
          type="button"
          className="message-composer__attach"
          aria-label="Attach a file"
          title="Attach a file"
          onClick={() => attachmentRef.current?.click()}
        >
          <MessageIcon name="attachment" size={21} />
        </button>

        <textarea
          ref={textareaRef}
          value={draft.text}
          rows={1}
          placeholder="Write a message..."
          aria-label="Write a message"
          onChange={(event) =>
            onDraftChange({
              text: event.target.value,
            })
          }
          onKeyDown={(event) => {
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
              event.preventDefault();

              if (!event.repeat) {
                submitMessage();
              }
            }
          }}
        />

        <button
          type="submit"
          className="message-composer__send"
          aria-label="Send preview message"
          title="Send message"
          disabled={!canSend}
        >
          <MessageIcon name="send" size={21} />
        </button>
      </form>

      <div className="message-composer__hint">Enter to send · Shift + Enter for a new line</div>
    </div>
  );
}

/* ========================================
   MESSAGE THREAD
   ======================================== */

function MessageThread({ conversation, messages, draft, onDraftChange, onSend, onDelete }) {
  const viewportRef = useRef(null);
  const textareaRef = useRef(null);

  const nearBottomRef = useRef(true);
  const previousLastIdRef = useRef(null);

  const [showJump, setShowJump] = useState(false);
  const [notice, setNotice] = useState(null);

  /* ========================================
     NOTIFICATION MANAGEMENT
     ======================================== */

  const dismissNotice = useCallback(() => {
    if (document.activeElement?.closest('.inline-notice__dismiss')) {
      textareaRef.current?.focus({
        preventScroll: true,
      });
    }

    setNotice(null);
  }, []);

  /* ========================================
     MESSAGE SCROLLING
     ======================================== */

  function scrollToLatest() {
    const viewport = viewportRef.current;

    if (!viewport) return;

    viewport.scrollTop = viewport.scrollHeight;

    nearBottomRef.current = true;
  }

  useLayoutEffect(() => {
    const viewport = viewportRef.current;

    if (!viewport) return;

    const lastMessage = messages.at(-1);

    const ownNewMessage =
      lastMessage &&
      lastMessage.sender === PREVIEW_USERNAME &&
      previousLastIdRef.current !== lastMessage.id;

    if (nearBottomRef.current || ownNewMessage) {
      viewport.scrollTop = viewport.scrollHeight;
    }

    previousLastIdRef.current = lastMessage?.id ?? null;
  }, [messages]);

  /*
   * Preserve the bottom position when the
   * composer, attachments or notices change
   * the available message viewport height.
   */

  useLayoutEffect(() => {
    const viewport = viewportRef.current;

    if (!viewport || typeof ResizeObserver === 'undefined') {
      return;
    }

    const observer = new ResizeObserver(() => {
      if (viewport.clientHeight > 0 && nearBottomRef.current) {
        viewport.scrollTop = viewport.scrollHeight;
      }
    });

    observer.observe(viewport);

    return () => {
      observer.disconnect();
    };
  }, []);

  function handleScroll() {
    const viewport = viewportRef.current;

    if (!viewport || viewport.clientHeight === 0) {
      return;
    }

    const distance = viewport.scrollHeight - viewport.clientHeight - viewport.scrollTop;

    const nearBottom = distance < 100;

    nearBottomRef.current = nearBottom;

    setShowJump(!nearBottom);
  }

  /* ========================================
     REPLY
     ======================================== */

  function handleReply(message) {
    onDraftChange({
      replyId: message.id,
    });

    textareaRef.current?.focus({
      preventScroll: true,
    });
  }

  /* ========================================
     COPY MESSAGE
     ======================================== */

  async function handleCopy(text) {
    try {
      await navigator.clipboard.writeText(text);

      setNotice({
        kind: 'success',
        title: 'Message copied',
        message: 'The message text was copied to your clipboard.',
      });
    } catch {
      setNotice({
        kind: 'error',
        title: 'Unable to copy message',
        message: 'Clipboard access is unavailable or was denied.',
      });
    }
  }

  /* ========================================
     SEND MESSAGE
     ======================================== */

  function handleSend() {
    if (!draft.text.trim() && !draft.attachment) {
      return;
    }

    onSend({
      text: draft.text.trim(),
      attachment: draft.attachment,
      replyId: draft.replyId,
    });

    onDraftChange(createEmptyDraft());

    dismissNotice();

    nearBottomRef.current = true;

    setShowJump(false);

    textareaRef.current?.focus({
      preventScroll: true,
    });
  }

  return (
    <>
      <div className="message-thread">
        <div
          ref={viewportRef}
          className="message-viewport"
          aria-label="Message history"
          tabIndex={0}
          onScroll={handleScroll}
        >
          {messages.length === 0 ? (
            <div className="message-thread__empty">
              <MessageIcon name="chat" size={44} />

              <h3>Start a conversation</h3>

              <p>Send your first preview message to {conversation.name}.</p>
            </div>
          ) : (
            <div className="message-history">
              {messages.map((message) => (
                <MessageBubble
                  key={message.id}
                  message={message}
                  messages={messages}
                  isGroup={conversation.type === 'group'}
                  onReply={handleReply}
                  onDelete={(id) => {
                    onDelete(id);

                    if (draft.replyId === id) {
                      onDraftChange({
                        replyId: null,
                      });
                    }
                  }}
                  onCopy={handleCopy}
                />
              ))}
            </div>
          )}
        </div>

        {showJump && (
          <button
            type="button"
            className="message-thread__jump"
            aria-label="Jump to latest message"
            title="Jump to latest message"
            onClick={() => {
              scrollToLatest();
              setShowJump(false);
            }}
          >
            <MessageIcon name="down" />
          </button>
        )}
      </div>

      <MessageComposer
        draft={draft}
        messages={messages}
        notice={notice}
        onNotice={setNotice}
        onDismissNotice={dismissNotice}
        onDraftChange={onDraftChange}
        onSend={handleSend}
        textareaRef={textareaRef}
      />
    </>
  );
}

/* ========================================
   PERSISTENT PER-CONVERSATION DRAFTS
   ======================================== */

function MessageWorkspace({ conversation, messages, onSend, onDelete }) {
  const [drafts, setDrafts] = useState({});

  if (!conversation) {
    return (
      <div className="message-workspace__empty">
        <MessageIcon name="chat" size={44} />

        <h2>Select a conversation</h2>

        <p>Choose an existing conversation or start a new one.</p>
      </div>
    );
  }

  const draft = drafts[conversation.id] ?? createEmptyDraft();

  function updateDraft(patch) {
    setDrafts((current) => ({
      ...current,

      [conversation.id]: {
        ...(current[conversation.id] ?? createEmptyDraft()),

        ...patch,
      },
    }));
  }

  return (
    <MessageThread
      key={conversation.id}
      conversation={conversation}
      messages={messages}
      draft={draft}
      onDraftChange={updateDraft}
      onSend={(message) => onSend(conversation.id, message)}
      onDelete={(messageId) => onDelete(conversation.id, messageId)}
    />
  );
}

export default MessageWorkspace;
