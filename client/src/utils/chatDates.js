// Calendar dates follow the user's local timezone, not UTC or a 24-hour offset.
const fullDate = new Intl.DateTimeFormat('en-GB', {
  weekday: 'long',
  day: 'numeric',
  month: 'short',
  year: 'numeric',
});

function localDateKey(date) {
  if (!Number.isFinite(date.getTime())) return null;
  return [
    String(date.getFullYear()).padStart(4, '0'),
    String(date.getMonth() + 1).padStart(2, '0'),
    String(date.getDate()).padStart(2, '0'),
  ].join('-');
}

export function messageDayGroups(rows, now = new Date()) {
  const today = localDateKey(now);
  const yesterday = localDateKey(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1));
  // History is journaled in receipt order. Present chronologically without
  // mutating the encrypted history or changing its deduplication semantics.
  const ordered = rows
    .map((row) => ({ row, date: new Date(row.createdAt ?? NaN) }))
    .sort((a, b) => {
      const first = a.date.getTime();
      const second = b.date.getTime();
      if (!Number.isFinite(first)) return Number.isFinite(second) ? 1 : 0;
      if (!Number.isFinite(second)) return -1;
      return first - second;
    });
  const groups = [];
  for (const { row, date } of ordered) {
    const key = localDateKey(date);
    if (!groups.length || groups.at(-1).key !== key) {
      const prefix = key === today ? 'Today · ' : key === yesterday ? 'Yesterday · ' : '';
      groups.push({
        key,
        label: key ? prefix + fullDate.format(date) : 'Date unavailable',
        rows: [],
      });
    }
    groups.at(-1).rows.push(row);
  }
  return groups;
}
