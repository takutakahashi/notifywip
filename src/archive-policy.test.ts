import { describe, expect, it } from 'vitest';
import { hasUnreadReports, shouldAutoArchive } from './archive-policy';

const report = (status: 'in_progress' | 'done' | 'need_action', read_at: number | null = null) => ({ payload: { status }, read_at });

describe('shouldAutoArchive', () => {
  it('keeps an agent whose latest report is done', () => {
    expect(shouldAutoArchive([report('done')])).toBe(false);
  });

  it.each(['in_progress', 'done', 'need_action'] as const)('keeps an agent with an unread %s report', (status) => {
    expect(shouldAutoArchive([report(status)])).toBe(false);
  });

  it('archives an inactive agent after every report has been read', () => {
    expect(shouldAutoArchive([report('need_action', 1)])).toBe(true);
  });

  it('does not archive an agent when an older report is still unread', () => {
    expect(shouldAutoArchive([report('in_progress', 1), report('done')])).toBe(false);
  });
});

describe('hasUnreadReports', () => {
  it.each(['in_progress', 'done', 'need_action'] as const)('finds an unread %s report', (status) => {
    expect(hasUnreadReports([report(status)])).toBe(true);
  });

  it('returns false when every report has been read', () => {
    expect(hasUnreadReports([report('need_action', 1), report('in_progress', 2), report('done', 3)])).toBe(false);
  });
});
