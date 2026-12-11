import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildAttachmentIndex,
  filterAttachments,
  summarizeAttachments,
} from '../src/utils/attachmentIndex.js';

const account = '_actvt';

function createData() {
  return {
    conversations: [
      { id: 'chat-1', name: '_radiant' },
      { id: 'chat-2', name: '_nova' },
    ],

    messages: {
      'chat-1': [
        {
          id: 'm1',
          sender: account,
          createdAt: 100,
          attachment: {
            name: 'project.zip',
            size: 1000,
          },
        },
        {
          id: 'm2',
          sender: '_radiant',
          createdAt: 200,
          attachment: {
            name: 'notes.pdf',
            size: 2000,
          },
        },
        {
          id: 'm3',
          sender: account,
          createdAt: 300,
          deleted: true,
          attachment: {
            name: 'deleted.txt',
            size: 500,
          },
        },
      ],

      'chat-2': [
        {
          id: 'm4',
          sender: '_nova',
          createdAt: 400,
          text: 'Hello',
        },
      ],
    },
  };
}

test('indexes attachments from existing conversations', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.equal(files.length, 2);
});

test('classifies uploaded and received attachments', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.equal(files.find((file) => file.messageId === 'm1').direction, 'uploaded');

  assert.equal(files.find((file) => file.messageId === 'm2').direction, 'received');
});

test('excludes deleted attachments and text-only messages', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.equal(
    files.some((file) => ['m3', 'm4'].includes(file.messageId)),
    false,
  );
});

test('sorts newest attachments first', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.deepEqual(
    files.map((file) => file.messageId),
    ['m2', 'm1'],
  );
});

test('filters attachments by direction', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.equal(filterAttachments(files, 'uploaded').length, 1);

  assert.equal(filterAttachments(files, 'received').length, 1);
});

test('searches filenames and conversations case-insensitively', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.equal(filterAttachments(files, 'uploaded', 'PROJECT').length, 1);

  assert.equal(filterAttachments(files, 'received', '_RADIANT').length, 1);

  assert.equal(filterAttachments(files, 'received', 'unknown').length, 0);
});

test('calculates attachment counts and total bytes', () => {
  const files = buildAttachmentIndex(createData(), account);

  assert.deepEqual(summarizeAttachments(files), {
    count: 2,
    bytes: 3000,
  });
});

test('handles empty conversations', () => {
  assert.deepEqual(
    buildAttachmentIndex(
      {
        conversations: [],
        messages: {},
      },
      account,
    ),
    [],
  );
});
