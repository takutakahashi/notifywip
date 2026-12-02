import type { WorkStatus } from './shared';

type ArchiveReport = { read_at: number | null; payload: { status: WorkStatus } };

export const shouldAutoArchive = (reports: ArchiveReport[]): boolean => (
  reports[0]?.payload.status !== 'done'
  && !reports.some((report) => report.read_at === null && report.payload.status === 'need_action')
);
