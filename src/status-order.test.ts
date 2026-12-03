import { describe, expect, it } from 'vitest';
import { groupStatusesNewestFirst } from './status-order';

describe('groupStatusesNewestFirst', () => {
  it('orders agents by the time their latest status was received', () => {
    const grouped = groupStatusesNewestFirst([
      { id: 'older-a', agent_id: 'agent-a', created_at: '2026-12-03 10:00:00' },
      { id: 'latest-b', agent_id: 'agent-b', created_at: '2026-12-03 10:02:00' },
      { id: 'latest-a', agent_id: 'agent-a', created_at: '2026-12-03 10:01:00' },
    ]);

    expect([...grouped.keys()]).toEqual(['agent-b', 'agent-a']);
    expect(grouped.get('agent-a')?.map(({ id }) => id)).toEqual(['latest-a', 'older-a']);
  });

  it('preserves API receive order for statuses received in the same second', () => {
    const grouped = groupStatusesNewestFirst([
      { id: 'received-second', agent_id: 'agent-b', created_at: '2026-12-03 10:00:00' },
      { id: 'received-first', agent_id: 'agent-a', created_at: '2026-12-03 10:00:00' },
    ]);

    expect([...grouped.keys()]).toEqual(['agent-b', 'agent-a']);
  });
});
