// ABOUTME: Tests for the schedule text of a report and for the request bodies its form sends.
// ABOUTME: An edit must send no field that did not change: a sent schedule field makes the server plan the next run again.

import { describe, expect, it } from 'vitest'
import { makeReport } from '@/__tests__/fixtures'
import { createBody, patchBody, reportDraft, scheduleText, type ReportDraft } from '@/lib/reports'

const weekly = makeReport({
  name: 'Weekly',
  frequency: 'weekly',
  weekday: 'monday',
  scheduled_time: '08:00:00',
  timezone: 'Europe/Berlin',
  severity_threshold: 'high',
  send_on_empty: true,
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

describe('createBody', () => {
  const draft: ReportDraft = {
    name: ' Morning ',
    frequency: 'daily',
    weekday: 'friday',
    time: '08:00',
    timezone: 'Europe/Berlin',
    severity: '',
    sendOnEmpty: true,
  }

  it('has every key the API requires, and no weekday for a daily report', () => {
    expect(createBody(draft)).toEqual({
      name: 'Morning',
      frequency: 'daily',
      scheduled_time: '08:00',
      timezone: 'Europe/Berlin',
      severity_threshold: null,
      send_on_empty: true,
      watchlist_ids: [],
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
