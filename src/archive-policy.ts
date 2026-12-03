import type { WorkStatus } from './shared';

type ArchiveReport = { read_at: number | null; payload: { status: WorkStatus } };

export const hasUnreadReports = (reports: ArchiveReport[]): boolean => (
  reports.some((report) => report.read_at === null)
);

export const shouldAutoArchive = (reports: ArchiveReport[]): boolean => (
  reports[0]?.payload.status !== 'done'
  && !hasUnreadReports(reports)
);
