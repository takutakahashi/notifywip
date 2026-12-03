const UTC_WITHOUT_OFFSET = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

export const parseUtcTimestamp = (value: string): Date => {
  const normalized = UTC_WITHOUT_OFFSET.test(value) ? `${value.replace(' ', 'T')}Z` : value;
  return new Date(normalized);
};

export const clientTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;

export const formatTime = (value: string): string => new Intl.DateTimeFormat('ja-JP', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: clientTimeZone,
}).format(parseUtcTimestamp(value));
