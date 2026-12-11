import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { AUTH_LIMITS, usernameSchema, normalizeUsername } from '@parallax/shared';

import { PREVIEW_USERS } from '../../fixtures/conversations.js';

import { captureDiscoveryElements, morphDiscoveryElements } from '../../utils/conversationMorph.js';

import { getMessagePreview } from '../../utils/messageUtils.js';

import MessageWorkspace from './MessageWorkspace.jsx';

import './ChatWorkspace.css';
import './ConversationMotion.css';

const PREFIX = AUTH_LIMITS.USERNAME_PREFIX;
const PREVIEW_USERNAME = '_actvt';

const EMPTY_MESSAGES = Object.freeze([]);

const FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'unread', label: 'Unread' },
  { id: 'groups', label: 'Groups' },
];

/* ========================================
   CHAT ICONS
   ======================================== */

function ChatIcon({ name, size = 20 }) {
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
      {name === 'search' && (
        <>
          <circle cx="10.5" cy="10.5" r="6.5" />
          <path d="m16 16 4.5 4.5" />
        </>
      )}

      {name === 'close' && <path d="m6 6 12 12M18 6 6 18" />}

      {name === 'back' && <path d="m12 5-7 7 7 7M5 12h15" />}

      {name === 'group' && (
        <>
          <circle cx="9" cy="8" r="3" />
          <path d="M3 20v-2a6 6 0 0 1 12 0v2" />
          <path d="M16 5a3 3 0 0 1 0 6M17 14a5 5 0 0 1 4 5v1" />
        </>
      )}
    </svg>
  );
}

/* ========================================
   CONVERSATION AVATAR
   ======================================== */

function ConversationAvatar({ initial, type = 'direct' }) {
  return (
    <span className="conversation-avatar" aria-hidden="true">
      {type === 'group' ? <ChatIcon name="group" size={20} /> : initial}
    </span>
  );
}

/* ========================================
   NEW CONVERSATION PLUS
   ======================================== */

function ConversationPlus() {
  return (
    <span className="new-conversation-plus" aria-hidden="true">
      <span className="new-conversation-plus__vertical" />
      <span className="new-conversation-plus__horizontal" />
    </span>
  );
}

/* ========================================
   USER DISCOVERY
   ======================================== */

function UserDiscovery({ onSelect, onClose }) {
  const [username, setUsername] = useState(PREFIX);

  const [attempted, setAttempted] = useState(false);

  const [result, setResult] = useState(null);

  const validation = usernameSchema.safeParse(username);

  function handleUsernameChange(event) {
    const value = event.target.value.trimStart();

    setUsername(value.startsWith(PREFIX) ? value : `${PREFIX}${value}`);

    setAttempted(false);
    setResult(null);
  }

  function handleSearch(event) {
    event.preventDefault();

    if (!validation.success) return;

    const canonical = normalizeUsername(username);

    const match = PREVIEW_USERS.find((user) => user.username === canonical);

    setResult(match ?? null);
    setAttempted(true);
  }

  return (
    <section
      className="user-discovery"
      id="user-discovery"
      aria-label="New conversation"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          onClose();
        }
      }}
    >
      <h3 className="user-discovery__title">New conversation</h3>

      <form className="user-discovery__form" onSubmit={handleSearch} noValidate>
        <label className="user-discovery__label" htmlFor="discovery-username">
          Exact username
        </label>

        <div className="user-discovery__input">
          <span className="user-discovery__outline" aria-hidden="true" />

          <input
            id="discovery-username"
            type="text"
            value={username}
            onChange={handleUsernameChange}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-describedby="discovery-feedback"
            aria-invalid={username !== PREFIX && !validation.success}
          />
        </div>

        <button type="submit" className="user-discovery__submit" disabled={!validation.success}>
          Find user
        </button>

        <div className="user-discovery__feedback" id="discovery-feedback" role="status">
          {username !== PREFIX && !validation.success
            ? validation.error.issues[0].message
            : attempted && !result
              ? 'No matching preview user found.'
              : attempted && result
                ? 'Matching preview user found.'
                : 'Search using an exact username.'}
        </div>
      </form>

      {result && (
        <button type="button" className="user-discovery__result" onClick={() => onSelect(result)}>
          <ConversationAvatar initial={result.initial} />

          <span className="user-discovery__identity">
            <strong>{result.username}</strong>
            <span>Open conversation</span>
          </span>
        </button>
      )}
    </section>
  );
}

/* ========================================
   CONVERSATION LIST ITEM
   ======================================== */

function ConversationItem({ conversation, selected, onSelect }) {
  return (
    <button
      type="button"
      className={['conversation-item', selected ? 'is-selected' : ''].filter(Boolean).join(' ')}
      aria-current={selected ? 'true' : undefined}
      onClick={() => onSelect(conversation.id)}
    >
      <ConversationAvatar initial={conversation.initial} type={conversation.type} />

      <span className="conversation-item__content">
        <span className="conversation-item__name">{conversation.name}</span>

        <span className="conversation-item__preview">{conversation.preview}</span>
      </span>

      <span className="conversation-item__meta">
        <span className="conversation-item__time">{conversation.timestamp}</span>

        {conversation.unread > 0 && (
          <span
            className="conversation-item__unread"
            aria-label={`${conversation.unread} unread messages`}
          >
            {conversation.unread > 99 ? '99+' : conversation.unread}
          </span>
        )}
      </span>
    </button>
  );
}

/* ========================================
   CONVERSATION WORKSPACE
   ======================================== */

function ChatWorkspace({ chatData, setChatData, initialConversationId = null }) {
  const [selectedId, setSelectedId] = useState(initialConversationId);

  const [query, setQuery] = useState('');

  const [filter, setFilter] = useState('all');

  const [discoveryOpen, setDiscoveryOpen] = useState(false);

  const workspaceRef = useRef(null);
  const discoveryButtonRef = useRef(null);
  const discoveryMotionRef = useRef(null);
  const transitionLock = useRef(false);

  useEffect(() => {
    return () => {
      discoveryMotionRef.current?.cancel();
    };
  }, []);

  const { conversations, messages } = chatData;

  const selected = conversations.find((conversation) => conversation.id === selectedId);

  const selectedMessages = messages[selectedId] ?? EMPTY_MESSAGES;

  const activeFilterIndex = FILTERS.findIndex((item) => item.id === filter);

  const normalizedQuery = query.trim().toLowerCase();

  const filteredConversations = conversations.filter((conversation) => {
    const matchesSearch = conversation.name.toLowerCase().includes(normalizedQuery);

    const matchesFilter =
      filter === 'all' ||
      (filter === 'unread' && conversation.unread > 0) ||
      (filter === 'groups' && conversation.type === 'group');

    return matchesSearch && matchesFilter;
  });

  /* ========================================
     DISCOVERY MOTION CONTROLLER
     ======================================== */

  async function toggleDiscovery(nextOpen) {
    if (transitionLock.current || nextOpen === discoveryOpen) {
      return;
    }

    const workspace = workspaceRef.current;

    if (!workspace) return;

    transitionLock.current = true;

    try {
      const sources = captureDiscoveryElements(workspace, discoveryOpen);

      flushSync(() => {
        setDiscoveryOpen(nextOpen);
      });

      const targets = captureDiscoveryElements(workspace, nextOpen);

      const motion = morphDiscoveryElements(sources, targets, !nextOpen);

      if (motion) {
        discoveryMotionRef.current = motion;

        await motion.finished;
      }
    } finally {
      discoveryMotionRef.current = null;
      transitionLock.current = false;

      const focusRemainsInWorkspace =
        document.activeElement === document.body || workspace.contains(document.activeElement);

      if (
        workspace.isConnected &&
        workspace.getClientRects().length > 0 &&
        focusRemainsInWorkspace
      ) {
        const focusTarget = nextOpen
          ? workspace.querySelector('#discovery-username')
          : discoveryButtonRef.current;

        focusTarget?.focus();
      }
    }
  }

  function closeDiscovery() {
    void toggleDiscovery(false);
  }

  /* ========================================
     CONVERSATION SELECTION
     ======================================== */

  function focusConversationHeading() {
    workspaceRef.current?.querySelector('.message-workspace__identity h2')?.focus({
      preventScroll: true,
    });
  }

  function selectConversation(id) {
    discoveryMotionRef.current?.cancel();

    flushSync(() => {
      setSelectedId(id);

      setChatData((current) => ({
        ...current,

        conversations: current.conversations.map((conversation) =>
          conversation.id === id
            ? {
                ...conversation,
                unread: 0,
              }
            : conversation,
        ),
      }));
    });

    if (filter === 'unread' || window.matchMedia('(max-width: 700px)').matches) {
      focusConversationHeading();
    }
  }

  function returnToConversationList() {
    flushSync(() => {
      setSelectedId(null);
    });

    workspaceRef.current?.querySelector('.conversation-search input')?.focus({
      preventScroll: true,
    });
  }

  /* ========================================
     OPEN DISCOVERED USER
     ======================================== */

  function openUserConversation(user) {
    const existing = conversations.find(
      (conversation) => conversation.type === 'direct' && conversation.name === user.username,
    );

    const conversationId = existing?.id ?? `direct-${user.id}`;

    discoveryMotionRef.current?.cancel();

    flushSync(() => {
      setChatData((current) => {
        if (existing) {
          return {
            ...current,

            conversations: current.conversations.map((conversation) =>
              conversation.id === conversationId
                ? {
                    ...conversation,
                    unread: 0,
                  }
                : conversation,
            ),
          };
        }

        return {
          conversations: [
            {
              id: conversationId,
              type: 'direct',
              name: user.username,
              initial: user.initial,
              preview: 'New conversation',
              timestamp: '',
              unread: 0,
            },

            ...current.conversations,
          ],

          messages: {
            ...current.messages,
            [conversationId]: [],
          },
        };
      });

      setSelectedId(conversationId);
      setQuery('');
      setFilter('all');
      setDiscoveryOpen(false);
    });

    focusConversationHeading();
  }

  /* ========================================
     SEND LOCAL PREVIEW MESSAGE
     ======================================== */

  function sendMessage(conversationId, payload) {
    if (!payload.text.trim() && !payload.attachment) {
      return;
    }

    const newMessage = {
      id: crypto.randomUUID(),
      sender: PREVIEW_USERNAME,
      text: payload.text,
      attachment: payload.attachment,
      createdAt: Date.now(),
      replyId: payload.replyId,
      deleted: false,
    };

    setChatData((current) => {
      const conversation = current.conversations.find((item) => item.id === conversationId);

      if (!conversation) {
        return current;
      }

      const updatedConversation = {
        ...conversation,

        preview: `You: ${getMessagePreview(newMessage)}`,

        timestamp: 'Now',
        unread: 0,
      };

      return {
        conversations: [
          updatedConversation,

          ...current.conversations.filter((item) => item.id !== conversationId),
        ],

        messages: {
          ...current.messages,

          [conversationId]: [...(current.messages[conversationId] ?? EMPTY_MESSAGES), newMessage],
        },
      };
    });
  }

  /* ========================================
     DELETE LOCAL PREVIEW MESSAGE
     ======================================== */

  function deleteMessage(conversationId, messageId) {
    setChatData((current) => {
      const existingMessages = current.messages[conversationId] ?? EMPTY_MESSAGES;

      const target = existingMessages.find((message) => message.id === messageId);

      if (!target || target.deleted || target.sender !== PREVIEW_USERNAME) {
        return current;
      }

      const updatedMessages = existingMessages.map((message) =>
        message.id === messageId
          ? {
              ...message,
              text: '',
              attachment: null,
              replyId: null,
              deleted: true,
            }
          : message,
      );

      const latestMessage = updatedMessages.at(-1);

      return {
        conversations: current.conversations.map((conversation) => {
          if (conversation.id !== conversationId || latestMessage?.id !== messageId) {
            return conversation;
          }

          return {
            ...conversation,

            preview: getMessagePreview(latestMessage),
          };
        }),

        messages: {
          ...current.messages,

          [conversationId]: updatedMessages,
        },
      };
    });
  }

  /* ========================================
     WORKSPACE INTERFACE
     ======================================== */

  return (
    <div
      ref={workspaceRef}
      className={['chat-workspace', selected ? 'has-selection' : ''].filter(Boolean).join(' ')}
    >
      <aside className="conversation-pane" aria-label="Conversations">
        <div className="conversation-pane__header">
          <h2 className="conversation-pane__title">Conversations</h2>

          <button
            ref={discoveryButtonRef}
            type="button"
            className="new-conversation-button"
            aria-label={discoveryOpen ? 'Close user discovery' : 'Start a new conversation'}
            aria-expanded={discoveryOpen}
            aria-controls={discoveryOpen ? 'user-discovery' : undefined}
            title={discoveryOpen ? 'Close' : 'New conversation'}
            onClick={() => void toggleDiscovery(!discoveryOpen)}
          >
            {discoveryOpen ? <ChatIcon name="close" /> : <ConversationPlus />}
          </button>
        </div>

        {discoveryOpen && (
          <UserDiscovery onSelect={openUserConversation} onClose={closeDiscovery} />
        )}

        <div className="conversation-search">
          <ChatIcon name="search" size={18} />

          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Find conversation..."
            aria-label="Find existing conversation"
            autoComplete="off"
          />

          {query && (
            <button
              type="button"
              aria-label="Clear conversation search"
              onClick={() => setQuery('')}
            >
              <ChatIcon name="close" size={16} />
            </button>
          )}
        </div>

        <div
          className="conversation-filters"
          role="group"
          aria-label="Filter conversations"
          style={{
            '--filter-index': activeFilterIndex,
          }}
        >
          {FILTERS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={filter === item.id ? 'is-active' : ''}
              aria-pressed={filter === item.id}
              onClick={() => setFilter(item.id)}
            >
              {item.label}
            </button>
          ))}

          <span className="conversation-filters__indicator" aria-hidden="true" />
        </div>

        <div className="conversation-list">
          {filteredConversations.length > 0 ? (
            filteredConversations.map((conversation) => (
              <ConversationItem
                key={conversation.id}
                conversation={conversation}
                selected={selectedId === conversation.id}
                onSelect={selectConversation}
              />
            ))
          ) : (
            <div className="conversation-list__empty" role="status">
              No matching conversations.
            </div>
          )}
        </div>
      </aside>

      <section className="message-workspace" aria-label="Message workspace">
        {selected && (
          <header className="message-workspace__header">
            <button
              type="button"
              className="message-workspace__back"
              aria-label="Back to conversations"
              onClick={returnToConversationList}
            >
              <ChatIcon name="back" />
            </button>

            <ConversationAvatar initial={selected.initial} type={selected.type} />

            <div className="message-workspace__identity">
              <h2 tabIndex={-1}>{selected.name}</h2>

              <span>
                {selected.type === 'group' ? 'Group conversation' : 'Direct conversation'}
              </span>
            </div>
          </header>
        )}

        <MessageWorkspace
          conversation={selected}
          messages={selectedMessages}
          onSend={sendMessage}
          onDelete={deleteMessage}
        />
      </section>
    </div>
  );
}

export default ChatWorkspace;
