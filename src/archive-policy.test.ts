import { describe, expect, it } from 'vitest';
import { hasUnreadNeedAction, shouldAutoArchive } from './archive-policy';

const report = (status: 'in_progress' | 'done' | 'need_action', read_at: number | null = null) => ({ payload: { status }, read_at });

describe('shouldAutoArchive', () => {
  it('keeps an agent whose latest report is done', () => {
    expect(shouldAutoArchive([report('done')])).toBe(false);
  });

  it('keeps an agent with an unread need-action report', () => {
    expect(shouldAutoArchive([report('in_progress'), report('need_action')])).toBe(false);
  });

  it('archives an agent after its need-action report has been read', () => {
    expect(shouldAutoArchive([report('need_action', 1)])).toBe(true);
  });

  it('archives an inactive in-progress agent', () => {
    expect(shouldAutoArchive([report('in_progress')])).toBe(true);
  });
});

describe('hasUnreadNeedAction', () => {
  it('finds an unread request for action', () => {
    expect(hasUnreadNeedAction([report('done', 1), report('need_action')])).toBe(true);
  });

  it('treats a read request for action as read', () => {
    expect(hasUnreadNeedAction([report('need_action', 1), report('in_progress')])).toBe(false);
  });
});
