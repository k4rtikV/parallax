// Unread state is part of the same authenticated, encrypted history row.
// Legacy receipts (without unread) are treated as read, not newly delivered.
export function unreadCount(rows) {
  return rows.filter(
    (row) => row.direction === 'in' && row.status === 'received' && row.unread === true,
  ).length;
}

export function unreadIds(rows) {
  return rows
    .filter((row) => row.direction === 'in' && row.status === 'received' && row.unread === true)
    .map((row) => row.id);
}

export function markDisplayedRead(rows, displayedIds) {
  const ids = new Set(displayedIds);
  let changed = false;
  for (const row of rows) {
    if (
      row.direction === 'in' &&
      row.status === 'received' &&
      row.unread === true &&
      ids.has(row.id)
    ) {
      row.unread = false;
      changed = true;
    }
  }
  return changed;
}
