import test from 'node:test';
import assert from 'node:assert/strict';
import { messageDayGroups } from '../src/utils/chatDates.js';

const local = (year, month, day, hour = 12, minute = 0) =>
  new Date(year, month - 1, day, hour, minute);
const row = (id, date, status = 'received') => ({ id, createdAt: date.toISOString(), status });

test('one separator per local calendar day with yesterday and today labels', () => {
  const rows = [
    row('a', local(2026, 12, 24)),
    row('b', local(2026, 12, 26)),
    row('c', local(2026, 12, 27, 0, 1)),
    row('d', local(2026, 12, 27, 18)),
  ];
  const groups = messageDayGroups(rows, local(2026, 12, 27, 20));
  assert.deepEqual(
    groups.map((group) => group.label),
    ['Thursday, 24 Dec 2026', 'Yesterday · Saturday, 26 Dec 2026', 'Today · Sunday, 27 Dec 2026'],
  );
  assert.deepEqual(
    groups.map((group) => group.rows.map(({ id }) => id)),
    [['a'], ['b'], ['c', 'd']],
  );
});

test('local midnight and year boundaries use calendar dates rather than elapsed hours', () => {
  const rows = [row('a', local(2026, 12, 31, 23, 59)), row('b', local(2027, 1, 1, 0, 1))];
  assert.deepEqual(
    messageDayGroups(rows, local(2027, 1, 1, 0, 2)).map(({ label }) => label),
    ['Yesterday · Thursday, 31 Dec 2026', 'Today · Friday, 1 Jan 2027'],
  );
  assert.equal(
    messageDayGroups(rows, local(2027, 1, 2))[1].label,
    'Yesterday · Friday, 1 Jan 2027',
  );
});

test('display sorts history chronologically without mutating durable receipt order', () => {
  const rows = Object.freeze([
    row('late', local(2026, 12, 28)),
    row('old', local(2026, 12, 24)),
    row('pending', local(2026, 12, 27), 'pending'),
    row('same', local(2026, 12, 27)),
  ]);
  const groups = messageDayGroups(rows, local(2026, 12, 28));
  assert.deepEqual(
    groups.flatMap((group) => group.rows.map(({ id }) => id)),
    ['old', 'pending', 'same', 'late'],
  );
  assert.deepEqual(
    rows.map(({ id }) => id),
    ['late', 'old', 'pending', 'same'],
  );
});

test('empty and invalid timestamps never crash the timeline or create misleading dates', () => {
  assert.deepEqual(messageDayGroups([], local(2026, 12, 27)), []);
  const unknown = { id: 'broken', createdAt: 'invalid' };
  const missing = { id: 'missing', createdAt: null };
  const groups = messageDayGroups(
    [unknown, row('valid', local(2026, 12, 27)), missing],
    local(2026, 12, 27),
  );
  assert.equal(groups.length, 2);
  assert.equal(groups[1].label, 'Date unavailable');
  assert.deepEqual(groups[1].rows, [unknown, missing]);
});

test('server acceptance moving a pending message to the next day updates its group', () => {
  const pending = row('one', local(2026, 12, 26, 23, 59), 'pending');
  const sent = { ...pending, status: 'sent', createdAt: local(2026, 12, 27, 0, 1).toISOString() };
  const now = local(2026, 12, 27);
  assert.equal(messageDayGroups([pending], now)[0].key, '2026-12-26');
  assert.equal(messageDayGroups([sent], now)[0].key, '2026-12-27');
});
