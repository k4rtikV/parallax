import { useState } from 'react';

import CubeView from '../motion/CubeView.jsx';

import { filterAttachments, summarizeAttachments } from '../../utils/attachmentIndex.js';

import { formatFileSize } from '../../utils/messageUtils.js';

import './FilesWorkspace.css';

function FileIcon({ size = 24 }) {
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
      <path d="M6 3h8l4 4v14H6Z" />
      <path d="M14 3v5h4M9 13h6M9 16h6" />
    </svg>
  );
}

function formatDate(timestamp) {
  return new Intl.DateTimeFormat(undefined, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(new Date(timestamp));
}

function FileItem({ file }) {
  return (
    <article className="files-item">
      <span className="files-item__icon">
        <FileIcon />
      </span>

      <div className="files-item__details">
        <strong title={file.name}>{file.name}</strong>

        <span title={file.conversationName}>{file.conversationName}</span>

        <span>{formatDate(file.createdAt)}</span>
      </div>

      <div className="files-item__size">{formatFileSize(file.size)}</div>
    </article>
  );
}

function FileCollection({ files, direction, query }) {
  const filtered = filterAttachments(files, direction, query);

  const summary = summarizeAttachments(filtered);

  const title = direction === 'uploaded' ? 'Uploaded files' : 'Received files';

  return (
    <div className="files-collection">
      <header className="files-collection__header">
        <h2>{title}</h2>

        <span>
          {summary.count} {summary.count === 1 ? 'file' : 'files'}
          {' · '}
          {formatFileSize(summary.bytes)}
        </span>
      </header>

      {filtered.length > 0 ? (
        <div className="files-collection__list">
          {filtered.map((file) => (
            <FileItem key={file.id} file={file} />
          ))}
        </div>
      ) : (
        <div className="files-collection__empty">
          <FileIcon size={44} />

          <h3>{query.trim() ? 'No matching files' : 'No attachments yet'}</h3>

          <p>
            {query.trim()
              ? 'Try a different filename or conversation.'
              : direction === 'uploaded'
                ? 'Files you send will appear here.'
                : 'Files you receive will appear here.'}
          </p>
        </div>
      )}
    </div>
  );
}

function FilesWorkspace({ attachments, active, motionEnabled = true, preview = false }) {
  const [query, setQuery] = useState('');

  const summary = summarizeAttachments(attachments);

  const faces = [
    {
      id: 'uploaded',
      label: 'Uploaded',
      content: <FileCollection files={attachments} direction="uploaded" query={query} />,
    },
    {
      id: 'received',
      label: 'Received',
      content: <FileCollection files={attachments} direction="received" query={query} />,
    },
  ];

  return (
    <section className="files-workspace" aria-labelledby="files-heading">
      <header className="files-workspace__header">
        <h1 id="files-heading">Files</h1>

        <p>Manage attachments across your conversations.</p>
      </header>

      <div className="files-summary">
        <div>
          <span>Indexed attachments</span>
          <strong>{summary.count}</strong>
        </div>

        <div>
          <span>Combined file size</span>
          <strong>{formatFileSize(summary.bytes)}</strong>
        </div>
      </div>

      <div className="files-search">
        <svg
          width="18"
          height="18"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          aria-hidden="true"
        >
          <circle cx="10.5" cy="10.5" r="6.5" />
          <path d="m16 16 4.5 4.5" />
        </svg>

        <input
          type="search"
          placeholder="Search files..."
          aria-label="Search attachments"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />

        {query && (
          <button type="button" aria-label="Clear file search" onClick={() => setQuery('')}>
            ×
          </button>
        )}
      </div>

      <CubeView faces={faces} active={active} motionEnabled={motionEnabled} />

      <p className="files-workspace__notice">
        {preview
          ? 'Development preview · Attachment metadata only. No files have been uploaded or downloaded.'
          : 'Encrypted file sharing is not available yet. Cloud storage has not been connected.'}
      </p>
    </section>
  );
}

export default FilesWorkspace;
