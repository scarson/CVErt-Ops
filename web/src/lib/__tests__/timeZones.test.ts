// ABOUTME: Tests for the time zones a report can be given and the one a new report starts with.
// ABOUTME: Covers zones the browser lacks and browsers that do not know their own zone.

import { afterEach, describe, expect, it, vi } from 'vitest'
import { browserTimeZone, timeZoneOptions } from '@/lib/timeZones'

function setBrowserZone(timeZone: string | undefined) {
  vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions').mockReturnValue({
    timeZone,
  } as Intl.ResolvedDateTimeFormatOptions)
}

afterEach(() => vi.restoreAllMocks())

describe('timeZoneOptions', () => {
  it('starts with UTC, once, and then lists the zones of the browser in order', () => {
    vi.spyOn(Intl, 'supportedValuesOf').mockReturnValue(['Europe/Berlin', 'UTC', 'America/New_York'])
    expect(timeZoneOptions('UTC')).toEqual(['UTC', 'America/New_York', 'Europe/Berlin'])
  })

  it('keeps a zone the browser does not list', () => {
    vi.spyOn(Intl, 'supportedValuesOf').mockReturnValue(['Europe/Berlin', 'Europe/Kiev'])
    expect(timeZoneOptions('Europe/Kyiv')).toEqual(['UTC', 'Europe/Berlin', 'Europe/Kiev', 'Europe/Kyiv'])
  })
})

describe('browserTimeZone', () => {
  it("is the browser's own zone", () => {
    setBrowserZone('Asia/Kolkata')
    expect(browserTimeZone()).toBe('Asia/Kolkata')
  })

  // The API refuses Etc/Unknown, which is what a browser reports when it cannot tell.
  it.each(['Etc/Unknown', undefined])('is UTC when the browser gives %s', (zone) => {
    setBrowserZone(zone)
    expect(browserTimeZone()).toBe('UTC')
  })
})
