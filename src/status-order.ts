export type ReceivedStatus = {
  agent_id: string;
  created_at: string;
};

export const groupStatusesNewestFirst = <T extends ReceivedStatus>(statuses: T[]): Map<string, T[]> => {
  // The API uses insertion order to break ties for statuses received in the same second.
  // Keep that order stable while making the newest-first contract explicit in the UI.
  const newestFirst = statuses
    .map((status, receivedOrder) => ({ status, receivedOrder }))
    .sort((left, right) => right.status.created_at.localeCompare(left.status.created_at) || left.receivedOrder - right.receivedOrder)
    .map(({ status }) => status);

  const grouped = new Map<string, T[]>();
  newestFirst.forEach((status) => grouped.set(status.agent_id, [...(grouped.get(status.agent_id) ?? []), status]));
  return grouped;
};
