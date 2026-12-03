import { describe, expect, it } from 'vitest';
import { formatTime, parseUtcTimestamp } from './time';

describe('JST time display', () => {
  it('treats a D1 timestamp without an offset as UTC', () => {
    expect(parseUtcTimestamp('2026-12-03 07:00:00').toISOString()).toBe('2026-12-03T07:00:00.000Z');
  });

  it('always formats timestamps in Japan Standard Time', () => {
    expect(formatTime('2026-12-03T07:00:00.000Z')).toContain('16:00');
  });
});
