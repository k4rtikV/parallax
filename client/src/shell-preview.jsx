import { StrictMode } from 'react';

import { createRoot } from 'react-dom/client';

import App from './App.jsx';

import AppShell from './components/shell/AppShell.jsx';

import './index.css';

const root = document.getElementById('root');

if (import.meta.env.DEV && root) {
  const params = new URLSearchParams(window.location.search);

  const integratedFlow = params.get('flow') === '1';

  document.body.classList.toggle('shell-preview-page', !integratedFlow);

  createRoot(root).render(
    <StrictMode>{integratedFlow ? <App PreviewShell={AppShell} /> : <AppShell />}</StrictMode>,
  );
}
