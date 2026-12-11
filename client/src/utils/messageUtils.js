export const MAX_ATTACHMENT_BYTES = 50_000_000;

export function formatFileSize(bytes) {
  if (bytes < 1000) {
    return `${bytes} B`;
  }

  if (bytes < 1_000_000) {
    return `${(bytes / 1000).toFixed(1)} KB`;
  }

  return `${(bytes / 1_000_000).toFixed(2)} MB`;
}

export function validateAttachment(file) {
  if (!file) {
    return 'Select a file first.';
  }

  if (file.size > MAX_ATTACHMENT_BYTES) {
    return 'The maximum attachment size is 50 MB.';
  }

  return '';
}

export function formatMessageTime(timestamp) {
  return new Intl.DateTimeFormat(undefined, {
    hour: 'numeric',
    minute: '2-digit',
    hour12: false,
  }).format(new Date(timestamp));
}

export function getMessagePreview(message) {
  if (!message) {
    return 'New conversation';
  }

  if (message.deleted) {
    return 'Message deleted';
  }

  if (message.text) {
    return message.text;
  }

  if (message.attachment) {
    return `Attachment: ${message.attachment.name}`;
  }

  return '';
}

export function createEmptyDraft() {
  return {
    text: '',
    attachment: null,
    replyId: null,
  };
}
