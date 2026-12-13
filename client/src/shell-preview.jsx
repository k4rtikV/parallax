import { StrictMode } from 'react';

import { createRoot } from 'react-dom/client';

import AppShell from './components/shell/AppShell.jsx';

import ChatWorkspace from './components/chats/ChatWorkspace.jsx';

import { PREVIEW_CONVERSATIONS } from './fixtures/conversations.js';

import { PREVIEW_MESSAGES } from './fixtures/messages.js';

import './index.css';
import './utils/shellMorph.css';

const root = document.getElementById('root');

if (import.meta.env.DEV && root) {
  document.body.classList.add('shell-preview-page');

  const preview = {
    ChatWorkspace,

    chatData: {
      conversations: [...PREVIEW_CONVERSATIONS],
      messages: { ...PREVIEW_MESSAGES },
    },
  };

  createRoot(root).render(
    <StrictMode>
      <AppShell
        account={{
          username: '_actvt',
        }}
        preview={preview}
      />
    </StrictMode>,
  );
}
