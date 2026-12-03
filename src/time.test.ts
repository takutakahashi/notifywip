import { describe, expect, it } from 'vitest';
import { clientTimeZone, formatTime, parseUtcTimestamp } from './time';

describe('client-local time display', () => {
  it('treats a D1 timestamp without an offset as UTC', () => {
    expect(parseUtcTimestamp('2026-12-03 07:00:00').toISOString()).toBe('2026-12-03T07:00:00.000Z');
  });

  it('uses the client time zone when formatting timestamps', () => {
    expect(clientTimeZone).toBe(Intl.DateTimeFormat().resolvedOptions().timeZone);
    expect(formatTime('2026-12-03T07:00:00.000Z')).toBe(new Intl.DateTimeFormat('ja-JP', {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: clientTimeZone,
    }).format(new Date('2026-12-03T07:00:00.000Z')));
  });
});
