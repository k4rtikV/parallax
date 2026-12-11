export function buildAttachmentIndex(chatData, currentUsername) {
  return chatData.conversations
    .flatMap((conversation) => {
      const messages = chatData.messages[conversation.id] ?? [];

      return messages
        .filter((message) => !message.deleted && message.attachment)
        .map((message) => ({
          id: `${conversation.id}:${message.id}`,

          messageId: message.id,
          conversationId: conversation.id,
          conversationName: conversation.name,

          name: message.attachment.name,
          size: message.attachment.size,

          sender: message.sender,
          createdAt: message.createdAt,

          direction: message.sender === currentUsername ? 'uploaded' : 'received',
        }));
    })
    .sort((a, b) => b.createdAt - a.createdAt);
}

export function filterAttachments(attachments, direction, query = '') {
  const normalizedQuery = query.trim().toLowerCase();

  return attachments.filter((attachment) => {
    const matchesDirection = attachment.direction === direction;

    const matchesQuery =
      attachment.name.toLowerCase().includes(normalizedQuery) ||
      attachment.conversationName.toLowerCase().includes(normalizedQuery);

    return matchesDirection && matchesQuery;
  });
}

export function summarizeAttachments(attachments) {
  return {
    count: attachments.length,

    bytes: attachments.reduce((total, attachment) => total + attachment.size, 0),
  };
}
