// ABOUTME: Date formatting shared by the pages.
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

// Formats a past date-time as "5 minutes ago", and as a calendar date after 30 days.
export function formatRelativeTime(dateStr: string): string {
  const date = new Date(dateStr)
  const now = new Date()
  const diffMs = now.getTime() - date.getTime()
  const diffMins = Math.floor(diffMs / 60_000)
  const diffHours = Math.floor(diffMs / 3_600_000)
  const diffDays = Math.floor(diffMs / 86_400_000)

  if (diffMins < 1) return 'just now'
  if (diffMins < 60) return `${diffMins} minute${diffMins === 1 ? '' : 's'} ago`
  if (diffHours < 24) return `${diffHours} hour${diffHours === 1 ? '' : 's'} ago`
  if (diffDays < 30) return `${diffDays} day${diffDays === 1 ? '' : 's'} ago`

  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

// Formats a date-time as "Jan 15, 2026, 4:05 AM EST", in the browser's time zone unless
// one is given. A zone the browser does not know gives UTC, which the text then names: the
// API takes every zone its server knows, "Local" among them.
export function formatDateTime(iso: string, timeZone?: string): string {
  const format = (zone?: string) =>
    new Date(iso).toLocaleString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      timeZoneName: 'short',
      timeZone: zone,
    })
  try {
    return format(timeZone)
  } catch {
    return format('UTC')
  }
}
