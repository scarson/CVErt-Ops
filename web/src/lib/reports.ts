// ABOUTME: The labels, schedule text and failure text of scheduled reports, and the values their form edits.
// ABOUTME: Turns those values into the body of a create request, or of a change that holds only what changed.

import type { components } from '@/lib/api/schema'
import { formatDateTime } from '@/lib/dates'
import { browserTimeZone } from '@/lib/timeZones'
import { sameWatchlists } from '@/lib/watchlists'

export type Report = components['schemas']['ReportEntry']
type CreateBody = components['schemas']['CreateReportBody']
type PatchBody = components['schemas']['PatchReportBody']

type Weekday = NonNullable<Report['weekday']>
type Severity = NonNullable<Report['severity_threshold']>

export const FREQUENCY_LABELS: Record<Report['frequency'], string> = {
  daily: 'Daily',
  weekly: 'Weekly',
}

/** In the order a week is listed. */
export const WEEKDAY_LABELS: Record<Weekday, string> = {
  monday: 'Monday',
  tuesday: 'Tuesday',
  wednesday: 'Wednesday',
  thursday: 'Thursday',
  friday: 'Friday',
  saturday: 'Saturday',
  sunday: 'Sunday',
}

/** By the lowest severity a report includes, or '' for a report without one. */
export const SEVERITY_LABELS: Record<Severity | '', string> = {
  '': 'All severities',
  low: 'Low and above',
  medium: 'Medium and above',
  high: 'High and above',
  critical: 'Critical only',
}

export const STATUS_LABELS: Record<Report['status'], string> = {
  active: 'Active',
  paused: 'Paused',
}

export const FAILURE_LABELS: Record<NonNullable<Report['last_failure']>['cause'], string> = {
  timeout: 'The run took longer than its time limit.',
  schedule: "No next run can be computed from the report's time, day and time zone.",
  internal: 'An internal error ended the run.',
}

// The API gives HH:MM:SS. The form shows seconds only when there are any.
function shortTime(time: string): string {
  return time.replace(/^(\d\d:\d\d):00$/, '$1')
}

// A time input gives HH:MM, or HH:MM:SS.
function withSeconds(time: string): string {
  return /^\d\d:\d\d$/.test(time) ? `${time}:00` : time
}

// Writes HH:MM:SS as the pages write the time of a run, such as "8:00 AM".
function timeText(time: string): string {
  return new Date(`1970-01-01T${time}Z`).toLocaleTimeString('en-US', {
    hour: 'numeric',
    minute: '2-digit',
    second: time.endsWith(':00') ? undefined : '2-digit',
    timeZone: 'UTC',
  })
}

/** Says when a report runs, such as "Weekly on Monday at 8:00 AM, Europe/Berlin". */
export function scheduleText(report: Report): string {
  const day = report.weekday ? ` on ${WEEKDAY_LABELS[report.weekday]}` : ''
  const time = timeText(report.scheduled_time)
  return `${FREQUENCY_LABELS[report.frequency]}${day} at ${time}, ${report.timezone}`
}

// A failed run leaves the report due. A new schedule, or resuming, plans another run in its place.
function isRetried(report: Report, now: Date): boolean {
  return report.last_failure !== undefined && report.status === 'active' && new Date(report.next_run_at) <= now
}

/** The next run in the report's time zone. A paused report keeps the time of one that will not happen. */
export function nextRunText(report: Report, now = new Date()): string {
  if (report.status === 'paused') return 'None while paused'
  return isRetried(report, now) ? 'Overdue, tried again until it succeeds' : formatDateTime(report.next_run_at, report.timezone)
}

/** When the time that the next digest covers starts, to follow "since". */
export function coveredSince(report: Report): string {
  return report.last_run_at ? 'the last run' : 'the report was created'
}

/** Says what follows the failed run of a report, and what becomes of the CVEs it did not send. */
export function failureText(report: Report, now = new Date()): string {
  if (report.status === 'paused') return 'It is not tried again while the report is paused.'
  const covered = `The digest covers the time since ${coveredSince(report)}.`
  return isRetried(report, now)
    ? `It is tried again automatically, at most about an hour after the last try, or shortly after the report is changed. ${covered}`
    : `It is not tried again before the next run. ${covered}`
}

/** What the form edits. */
export interface ReportDraft {
  name: string
  frequency: Report['frequency']
  /** Counts only while the frequency is weekly. */
  weekday: Weekday
  time: string
  timezone: string
  /** The lowest severity, or '' for all. */
  severity: Severity | ''
  sendOnEmpty: boolean
  /** The watchlists that limit the digests, in any order. None: all CVEs. */
  watchlistIds: string[]
}

/** The values of a stored report, or those a new one starts with. */
export function reportDraft(report?: Report): ReportDraft {
  if (!report) {
    return {
      name: '',
      frequency: 'daily',
      weekday: 'monday',
      time: '08:00',
      timezone: browserTimeZone(),
      severity: '',
      sendOnEmpty: true,
      watchlistIds: [],
    }
  }
  return {
    name: report.name,
    frequency: report.frequency,
    weekday: report.weekday ?? 'monday',
    time: shortTime(report.scheduled_time),
    timezone: report.timezone,
    severity: report.severity_threshold ?? '',
    sendOnEmpty: report.send_on_empty,
    watchlistIds: report.watchlist_ids,
  }
}

/** The fields in which two drafts differ. */
export function changedFields(a: ReportDraft, b: ReportDraft): (keyof ReportDraft)[] {
  return (Object.keys(a) as (keyof ReportDraft)[]).filter((key) =>
    key === 'watchlistIds' ? !sameWatchlists(a.watchlistIds, b.watchlistIds) : a[key] !== b[key],
  )
}

export function createBody(draft: ReportDraft): CreateBody {
  return {
    name: draft.name.trim(),
    frequency: draft.frequency,
    ...(draft.frequency === 'weekly' && { weekday: draft.weekday }),
    scheduled_time: draft.time,
    timezone: draft.timezone,
    severity_threshold: draft.severity || null,
    send_on_empty: draft.sendOnEmpty,
    watchlist_ids: draft.watchlistIds,
    ai_summary: false,
  }
}

/**
 * The fields of `after` that differ from `before`. The API plans the next run again for any
 * schedule field it is sent, even with the value it has, and a run that is due is then skipped. It
 * refuses watchlists that it is sent when one of them was deleted, though the report has them.
 */
export function patchBody(before: ReportDraft, after: ReportDraft): PatchBody {
  const frequencyChanged = after.frequency !== before.frequency
  const weekdayChanged = frequencyChanged || after.weekday !== before.weekday
  return {
    ...(after.name.trim() !== before.name.trim() && { name: after.name.trim() }),
    ...(frequencyChanged && { frequency: after.frequency }),
    ...(after.frequency === 'weekly' && weekdayChanged && { weekday: after.weekday }),
    ...(withSeconds(after.time) !== withSeconds(before.time) && { scheduled_time: after.time }),
    ...(after.timezone !== before.timezone && { timezone: after.timezone }),
    ...(after.severity !== before.severity && { severity_threshold: after.severity }),
    ...(after.sendOnEmpty !== before.sendOnEmpty && { send_on_empty: after.sendOnEmpty }),
    ...(!sameWatchlists(after.watchlistIds, before.watchlistIds) && { watchlist_ids: after.watchlistIds }),
  }
}
