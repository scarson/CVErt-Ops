// ABOUTME: Tests for the calendar-date formatter shared by the CVE pages.
// ABOUTME: The formatter must show the stored UTC day in every local time zone.
// @vitest-environment node

import { describe, it, expect, afterEach } from 'vitest'
import { formatCalendarDate } from '@/lib/dates'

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
