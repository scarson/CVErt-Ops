// ABOUTME: Tests for the schedule and failure texts of a report and for the request bodies its form sends.
// ABOUTME: An edit must send no field that did not change: a sent schedule field makes the server plan the next run again.

import { describe, expect, it } from 'vitest'
import { makeReport } from '@/__tests__/fixtures'
import {
  createBody,
  failureText,
  nextRunText,
  patchBody,
  reportDraft,
  scheduleText,
  type ReportDraft,
} from '@/lib/reports'

const weekly = makeReport({
  name: 'Weekly',
  frequency: 'weekly',
  weekday: 'monday',
  scheduled_time: '08:00:00',
  timezone: 'Europe/Berlin',
  severity_threshold: 'high',
  send_on_empty: true,
  watchlist_ids: ['wl-1', 'wl-2'],
})
const daily = makeReport({ scheduled_time: '08:00:30' })

const edited = (report: typeof weekly, change: Partial<ReportDraft>) =>
  patchBody(reportDraft(report), { ...reportDraft(report), ...change })

describe('scheduleText', () => {
  it.each([
    [weekly, 'Weekly on Monday at 8:00 AM, Europe/Berlin'],
    [makeReport({ scheduled_time: '17:05:00' }), 'Daily at 5:05 PM, UTC'],
    [makeReport({ scheduled_time: '00:00:00' }), 'Daily at 12:00 AM, UTC'],
    [makeReport({ scheduled_time: '12:30:00' }), 'Daily at 12:30 PM, UTC'],
    [daily, 'Daily at 8:00:30 AM, UTC'],
  ])('says when a report runs', (report, text) => {
    expect(scheduleText(report)).toBe(text)
  })
})

describe('a failed run', () => {
  const now = new Date('2025-01-20T09:30:00Z')
  const failed = makeReport({
    next_run_at: '2025-01-20T09:00:00Z',
    last_failure: { at: '2025-01-20T09:01:00Z', cause: 'timeout' },
  })

  it('is tried again while the report is due', () => {
    expect(nextRunText(failed, now)).toBe('Overdue, tried again until it succeeds')
    expect(failureText(failed, now)).toContain('tried again')
  })

  it.each([
    ['a paused report', { status: 'paused' }, 'None while paused', 'not tried again while the report is paused'],
    ['another schedule', { next_run_at: '2025-01-21T09:00:00Z' }, 'Jan 21, 2025, 9:00 AM UTC', 'not tried again before the next run'],
  ] as const)('is not tried again for %s', (_what, change, next, text) => {
    const report = { ...failed, ...change }
    expect(nextRunText(report, now)).toBe(next)
    expect(failureText(report, now)).toContain(text)
  })

  // The server starts a report's first digest at its creation.
  it.each([
    ['2025-01-13T09:00:00Z', 'the last run'],
    [undefined, 'the report was created'],
  ])('leaves its CVEs to the next digest: last run at %s', (last_run_at, start) => {
    for (const change of [{}, { next_run_at: '2025-01-21T09:00:00Z' }]) {
      expect(failureText({ ...failed, last_run_at, ...change }, now)).toContain(`The digest covers the time since ${start}.`)
    }
  })

  it('leaves the next run of a due report without one', () => {
    expect(nextRunText(makeReport({ next_run_at: '2025-01-20T09:00:00Z' }), now)).toBe('Jan 20, 2025, 9:00 AM UTC')
  })
})

describe('createBody', () => {
  const draft: ReportDraft = {
    name: ' Morning ',
    frequency: 'daily',
    weekday: 'friday',
    time: '08:00',
    timezone: 'Europe/Berlin',
    severity: '',
    sendOnEmpty: true,
    watchlistIds: ['wl-1'],
  }

  it('has every key the API requires, and no weekday for a daily report', () => {
    expect(createBody(draft)).toEqual({
      name: 'Morning',
      frequency: 'daily',
      scheduled_time: '08:00',
      timezone: 'Europe/Berlin',
      severity_threshold: null,
      send_on_empty: true,
      watchlist_ids: ['wl-1'],
      ai_summary: false,
    })
  })

  it('has the weekday of a weekly report', () => {
    expect(createBody({ ...draft, frequency: 'weekly', severity: 'critical', sendOnEmpty: false })).toMatchObject({
      frequency: 'weekly',
      weekday: 'friday',
      severity_threshold: 'critical',
      send_on_empty: false,
    })
  })
})

describe('patchBody', () => {
  it.each<[string, Partial<ReportDraft>, object]>([
    ['nothing', {}, {}],
    ['only spaces around the name', { name: ' Weekly ' }, {}],
    ['the name', { name: ' Ops ' }, { name: 'Ops' }],
    ['the time', { time: '09:30' }, { scheduled_time: '09:30' }],
    ['the same time, with its seconds', { time: '08:00:00' }, {}],
    ['the time zone', { timezone: 'UTC' }, { timezone: 'UTC' }],
    ['the weekday', { weekday: 'friday' }, { weekday: 'friday' }],
    ['weekly to daily', { frequency: 'daily' }, { frequency: 'daily' }],
    ['weekly to daily, after another weekday', { frequency: 'daily', weekday: 'friday' }, { frequency: 'daily' }],
    ['the severity', { severity: 'low' }, { severity_threshold: 'low' }],
    ['to all severities', { severity: '' }, { severity_threshold: '' }],
    ['what an empty report does', { sendOnEmpty: false }, { send_on_empty: false }],
    ['the watchlists', { watchlistIds: ['wl-2', 'wl-3'] }, { watchlist_ids: ['wl-2', 'wl-3'] }],
    ['to no watchlists', { watchlistIds: [] }, { watchlist_ids: [] }],
    ['the same watchlists in another order', { watchlistIds: ['wl-2', 'wl-1'] }, {}],
  ])('sends only what changed: %s', (_what, change, body) => {
    expect(edited(weekly, change)).toEqual(body)
  })

  it('sends the weekday with a change to weekly', () => {
    expect(edited(daily, { frequency: 'weekly' })).toEqual({ frequency: 'weekly', weekday: 'monday' })
  })

  it('leaves out the weekday of a report that stays daily', () => {
    expect(edited(daily, { weekday: 'friday' })).toEqual({})
  })

  it('shows and keeps the seconds of a stored time', () => {
    expect(reportDraft(daily).time).toBe('08:00:30')
    expect(reportDraft(weekly).time).toBe('08:00')
    expect(edited(daily, { name: 'Ops' })).toEqual({ name: 'Ops' })
    expect(edited(daily, { time: '08:00' })).toEqual({ scheduled_time: '08:00' })
  })
})
