// ABOUTME: Tests for the shared date formatters.
// ABOUTME: Covers calendar dates by UTC day, relative times, and times with their zone.
// @vitest-environment node

import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest'
import { formatCalendarDate, formatDateTime, formatRelativeTime } from '@/lib/dates'

describe('formatCalendarDate', () => {
  const originalTZ = process.env.TZ

  afterEach(() => {
    if (originalTZ === undefined) delete process.env.TZ
    else process.env.TZ = originalTZ
  })

  it('formats a YYYY-MM-DD date', () => {
    expect(formatCalendarDate('2021-12-10')).toBe('Dec 10, 2021')
  })

  it('formats a date-time by its UTC day', () => {
    expect(formatCalendarDate('2026-10-07T23:45:00Z')).toBe('Oct 7, 2026')
  })

  it('shows the stored day in a time zone west of UTC', () => {
    process.env.TZ = 'America/Los_Angeles'
    // Precondition: local-time formatting of a UTC-midnight date shows the previous day here.
    expect(
      new Date('2026-10-04T00:00:00Z').toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
      }),
    ).toBe('Oct 3, 2026')

    expect(formatCalendarDate('2026-10-04T00:00:00Z')).toBe('Oct 4, 2026')
    expect(formatCalendarDate('2021-12-10')).toBe('Dec 10, 2021')
  })
})

describe('formatRelativeTime', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-03-10T12:00:00Z'))
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it.each([
    ['2026-03-10T11:59:30Z', 'just now'],
    ['2026-03-10T11:59:00Z', '1 minute ago'],
    ['2026-03-10T11:01:00Z', '59 minutes ago'],
    ['2026-03-10T11:00:00Z', '1 hour ago'],
    ['2026-03-09T12:30:00Z', '23 hours ago'],
    ['2026-03-09T12:00:00Z', '1 day ago'],
    ['2026-02-09T12:00:00Z', '29 days ago'],
    ['2026-02-08T12:00:00Z', 'Feb 8, 2026'],
  ])('shows %s as %s', (iso, expected) => {
    expect(formatRelativeTime(iso)).toBe(expected)
  })
})

describe('formatDateTime', () => {
  it.each([
    ['UTC', 'Jan 15, 2026, 9:05 AM UTC'],
    ['America/New_York', 'Jan 15, 2026, 4:05 AM EST'],
  ])('shows date, time and zone in %s', (timeZone, expected) => {
    // Intl may put a narrow no-break space before AM.
    expect(formatDateTime('2026-01-15T09:05:00Z', timeZone).replace(/\s/g, ' ')).toBe(expected)
  })

  // The API takes any zone its server knows, which a browser may not.
  it.each(['Local', ''])('shows UTC for the zone %j, which browsers do not know', (timeZone) => {
    expect(formatDateTime('2026-01-15T09:05:00Z', timeZone)).toBe(formatDateTime('2026-01-15T09:05:00Z', 'UTC'))
  })

  it('uses the local zone when none is given', () => {
    const local = Intl.DateTimeFormat().resolvedOptions().timeZone
    expect(formatDateTime('2026-01-15T09:05:00Z')).toBe(formatDateTime('2026-01-15T09:05:00Z', local))
  })
})
