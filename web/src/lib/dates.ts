// ABOUTME: Date formatting shared by the CVE pages.
// ABOUTME: Calendar dates are shown by their UTC day, so every time zone shows the stored day.

// Formats a YYYY-MM-DD date or a date-time as "Dec 10, 2021", by its UTC day. A date
// without a time parses as 00:00 UTC, and local formatting would show the previous day
// in time zones west of UTC.
export function formatCalendarDate(dateStr: string): string {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    timeZone: 'UTC',
  })
}
