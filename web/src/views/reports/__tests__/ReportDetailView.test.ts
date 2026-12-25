// ABOUTME: Tests for the page of one report.
// ABOUTME: Covers the page states, roles, watchlists, a failed run, editing with only the changed fields, pausing, deleting and channels.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  loseFocus,
  setInputValue,
} from '@/__tests__/dom'
import { makeChannel, makeReport, makeWatchlist, ok, problem } from '@/__tests__/fixtures'
import { mountAt, signIn } from '@/__tests__/page'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import '@/views/reports/ReportDetailView.vue'
import '@/views/reports/ReportListView.vue'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPUT = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    PUT: (...args: unknown[]) => mockPUT(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

const REPORT = '/orgs/{org_id}/reports/{id}'
const BOUND = '/orgs/{org_id}/reports/{id}/channels'
const CHANNELS = '/orgs/{org_id}/channels'
const WATCHLISTS = '/orgs/{org_id}/watchlists'
const WRITE_CONTROLS = ['toggle-report', 'edit-report', 'delete-report']

const ofReport = { params: { path: { org_id: 'org-1', id: 'r-1' } } }
const weekly = makeReport({
  id: 'r-1',
  name: 'Week',
  frequency: 'weekly',
  weekday: 'monday',
  scheduled_time: '08:00:00',
  timezone: 'Europe/Berlin',
  severity_threshold: 'high',
  send_on_empty: true,
  next_run_at: '2025-01-20T07:00:00Z',
  last_run_at: '2025-01-13T07:00:00Z',
})

let wrapper: VueWrapper
let router: Router
let report: () => unknown
let bound: () => unknown
let watchlists: () => unknown

async function open(role = 'member') {
  const auth = signIn(role)
  ;({ wrapper, router } = await mountAt('/reports/r-1'))
  return auth
}

const callsTo = (path: string) => mockGET.mock.calls.filter(([called]) => called === path)
const patches = () => mockPATCH.mock.calls.map(([, options]) => (options as { body: unknown }).body)
const writeControls = () => WRITE_CONTROLS.filter((id) => findTestId(id) !== null)

async function click(id: string) {
  await clickTestId(id)
  await flushPromises()
}

async function choose(id: string, value: string) {
  const select = findTestId(id) as HTMLSelectElement
  select.value = value
  select.dispatchEvent(new Event('change', { bubbles: true }))
  await flushPromises()
}

async function submit() {
  document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }))
  await flushPromises()
}

// Leaves the request open until the test answers it.
function hold(method: typeof mockPATCH) {
  let resolve!: (result: unknown) => void
  method.mockReturnValue(new Promise((r) => (resolve = r)))
  return async (result: unknown) => {
    resolve(result)
    await flushPromises()
  }
}

// The value beside a term of the settings.
function setting(term: string): string | undefined {
  const dt = wrapper.findAll('dt').find((element) => element.text() === term)
  return dt?.element.nextElementSibling?.textContent?.trim()
}

describe('ReportDetailView', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    report = () => ok(weekly)
    bound = () => ok({ items: [] })
    watchlists = () =>
      ok({ items: [makeWatchlist({ id: 'wl-1', name: 'Production' }), makeWatchlist({ id: 'wl-2', name: 'Lab' })] })
    mockGET.mockImplementation(async (path) => {
      if (path === REPORT) return report()
      if (path === BOUND) return bound()
      if (path === WATCHLISTS) return watchlists()
      if (path === CHANNELS) return ok({ items: [makeChannel({ id: 'ch-1', name: 'Ops' })] })
      throw new Error(`unexpected request: ${path}`)
    })
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe('page states', () => {
    it('says that it is loading, under a heading', async () => {
      report = () => new Promise(() => {})
      await open()
      expect(wrapper.get('h1').text()).toBe('Report')
      expect(wrapper.text()).toContain('Loading report...')
    })

    it("shows the settings, with both runs in the report's time zone", async () => {
      await open('viewer')
      expect(callsTo(REPORT)).toEqual([[REPORT, { ...ofReport, signal: expect.any(AbortSignal) }]])
      expect(wrapper.get('h1').text()).toBe('Week')
      expect(setting('Status')).toBe('Active')
      expect(setting('Schedule')).toBe('Weekly on Monday at 8:00 AM, Europe/Berlin')
      expect(setting('Next run')).toBe('Jan 20, 2025, 8:00 AM GMT+1')
      expect(setting('Last run')).toBe('Jan 13, 2025, 8:00 AM GMT+1')
      expect(setting('Severity')).toBe('High and above')
      expect(setting('Empty digest')).toBe('Sent')
    })

    it('shows a paused report that has not run, without a next run', async () => {
      report = () =>
        ok(makeReport({ id: 'r-1', status: 'paused', next_run_at: '2024-01-01T09:00:00Z', send_on_empty: false }))
      await open('viewer')
      expect(setting('Status')).toBe('Paused')
      expect(setting('Schedule')).toBe('Daily at 9:00 AM, UTC')
      expect(setting('Next run')).toBe('None while paused')
      expect(setting('Last run')).toBe('Never')
      expect(setting('Severity')).toBe('All severities')
      expect(setting('Empty digest')).toBe('Not sent')
    })

    it.each([
      ['viewer', []],
      ['member', WRITE_CONTROLS],
      ['admin', WRITE_CONTROLS],
      ['owner', WRITE_CONTROLS],
    ])('shows a %s the controls %s', async (role, controls) => {
      await open(role)
      expect(writeControls()).toEqual(controls)
      expect(findTestId('bind-channel-ch-1') !== null).toBe(controls.length > 0)
    })

    it.each([
      ['not found', problem(404, undefined, 'not found'), 'Not found', true],
      ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'Organization suspended', false],
      ['forbidden', problem(403, undefined, 'not a member'), 'You do not have access to this page', true],
    ])('explains a report that is %s, without controls', async (_state, answer, title, linksBack) => {
      report = () => answer
      await open()
      expect(wrapper.text()).toContain(title)
      expect(wrapper.findAll('[aria-live] a').map((a) => a.attributes('href'))).toEqual(linksBack ? ['/reports'] : [])
      expect(writeControls()).toEqual([])
      expect(callsTo(BOUND)).toHaveLength(0)
    })

    it('shows a failure and loads again on request', async () => {
      report = () => problem(500, undefined, 'internal error')
      await open()
      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load the report. Please try again.')
      report = () => ok(weekly)
      await click('retry')
      expect(wrapper.get('h1').text()).toBe('Week')
    })

    it('goes to the list when the org changes', async () => {
      const auth = await open()
      await click('edit-report')
      auth.setActiveOrg('org-2')
      await flushPromises()
      expect(findTestId('report-name')).toBeNull()
      mockGET.mockResolvedValue(ok({ items: [] }))
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/reports'))
      expect(JSON.stringify([...callsTo(REPORT), ...callsTo(BOUND)])).not.toContain('org-2')
    })

    it('loads the other report when the address changes, and drops what was open for this one', async () => {
      const answer = hold(mockPATCH)
      await open()
      await click('toggle-report')
      report = () => ok(makeReport({ id: 'r-2', name: 'Morning' }))
      await router.push('/reports/r-2')
      await flushPromises()
      await answer(ok({ ...weekly, status: 'paused' }))

      expect(callsTo(REPORT).at(-1)![1]).toMatchObject({ params: { path: { id: 'r-2' } } })
      expect(wrapper.get('h1').text()).toBe('Morning')
      expect(setting('Status')).toBe('Active')
      expect(findTestId('report-status')!.textContent).toBe('')
      expect((findTestId('toggle-report') as HTMLButtonElement).disabled).toBe(false)
    })

    it.each([
      ['done', () => ok({ ...weekly, status: 'paused' }), 'report-status'],
      ['refused', () => problem(403, undefined, 'forbidden'), 'action-error'],
    ])('shows no outcome of this report at another: %s', async (_what, answer, shownIn) => {
      mockPATCH.mockResolvedValue(answer())
      await open()
      await click('toggle-report')
      expect(findTestId(shownIn)!.textContent).not.toBe('')

      report = () => ok(makeReport({ id: 'r-2', name: 'Morning' }))
      await router.push('/reports/r-2')
      await flushPromises()
      expect(findTestId('report-status')!.textContent).toBe('')
      expect(findTestId('action-error')).toBeNull()
    })

    it.each([
      ['edit-report', 'report-name'],
      ['delete-report', 'confirm-action'],
    ])('closes what %s opened when the address changes', async (opener, content) => {
      await open()
      await click(opener)
      expect(findTestId(content)).not.toBeNull()
      report = () => ok(makeReport({ id: 'r-2', name: 'Morning' }))
      await router.push('/reports/r-2')
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('Morning')
      expect(findTestId(content)).toBeNull()
    })

    it('does not load another report again when the answer for this one breaks off', async () => {
      let breakOff!: (reason: Error) => void
      mockPATCH.mockReturnValue(new Promise((_resolve, reject) => (breakOff = reject)))
      await open()
      await click('toggle-report')
      report = () => ok(makeReport({ id: 'r-2', name: 'Morning' }))
      await router.push('/reports/r-2')
      await flushPromises()
      breakOff(new Error('x'))
      await flushPromises()
      expect(callsTo(REPORT)).toHaveLength(2)
      expect(findTestId('action-error')).toBeNull()
    })
  })

  describe('watchlists', () => {
    const section = () => findTestId('report-watchlists-section')!.textContent!

    it('says that a report without any covers all CVEs, and loads none', async () => {
      await open('viewer')
      expect(section()).toContain('Digests of this report cover all CVEs.')
      expect(callsTo(WATCHLISTS)).toHaveLength(0)
    })

    it('links those that limit the digests, and names a deleted one as such', async () => {
      report = () => ok({ ...weekly, watchlist_ids: ['wl-2', 'deadbeef-0000'] })
      await open('viewer')
      const links = wrapper.findAll('[data-testid="report-watchlists-section"] a')
      expect(links.map((link) => [link.text(), link.attributes('href')])).toEqual([['Lab', '/watchlists/wl-2']])
      expect(section()).toContain('Deleted watchlist (deadbeef)')
      expect(section()).toContain('does not list CVEs that did not change since the last run')
      expect(section()).not.toContain('all CVEs')
      expect(section()).not.toContain('No watchlist is left')
    })

    it('says which changes a report that never ran covers', async () => {
      report = () => ok({ ...weekly, last_run_at: undefined, watchlist_ids: ['wl-2'] })
      await open('viewer')
      expect(section()).toContain('CVEs that did not change since the report was created.')
    })

    it.each([
      [true, 'its digests only say so'],
      [false, 'it sends nothing'],
    ])('says what a report does whose watchlists were all deleted, with empty digests sent: %s', async (sent, text) => {
      report = () => ok({ ...weekly, send_on_empty: sent, watchlist_ids: ['deadbeef-0000'] })
      await open('viewer')
      expect(section()).toContain('No watchlist is left, so no CVE can match this report')
      expect(section()).toContain(text)
    })
  })

  describe('a failed run', () => {
    it('is not mentioned when there is none', async () => {
      await open('viewer')
      expect(findTestId('report-failure')).toBeNull()
    })

    it.each([
      ['timeout', 'The run took longer than its time limit.'],
      ['schedule', "No next run can be computed from the report's time, day and time zone."],
      ['internal', 'An internal error ended the run.'],
    ] as const)('is shown with its time and its cause: %s', async (cause, text) => {
      report = () => ok({ ...weekly, last_failure: { at: '2025-01-20T07:02:00Z', cause } })
      await open('viewer')
      const shown = findTestId('report-failure')!.textContent!
      expect(shown).toContain('Jan 20, 2025, 8:02 AM GMT+1')
      expect(shown).toContain(text)
      expect(shown).toContain('tried again')
      expect(setting('Next run')).toBe('Overdue, tried again until it succeeds')
    })
  })

  describe('editing', () => {
    async function openForm() {
      await open()
      await click('edit-report')
    }

    it('shows the stored values', async () => {
      await openForm()
      const value = (id: string) => (findTestId(id) as HTMLSelectElement | HTMLInputElement).value
      expect(value('report-name')).toBe('Week')
      expect(value('report-frequency')).toBe('weekly')
      expect(value('report-weekday')).toBe('monday')
      expect(value('report-time')).toBe('08:00')
      expect(value('report-timezone')).toBe('Europe/Berlin')
      expect(value('report-severity')).toBe('high')
      expect(getInput('report-send-on-empty').checked).toBe(true)
    })

    it.each<[string, () => Promise<unknown>, object]>([
      ['the name', () => setInputValue('report-name', 'Ops'), { name: 'Ops' }],
      ['the time', () => setInputValue('report-time', '09:15'), { scheduled_time: '09:15' }],
      ['the time zone', () => choose('report-timezone', 'UTC'), { timezone: 'UTC' }],
      ['the weekday', () => choose('report-weekday', 'friday'), { weekday: 'friday' }],
      ['the frequency', () => choose('report-frequency', 'daily'), { frequency: 'daily' }],
      ['the severity', () => choose('report-severity', ''), { severity_threshold: '' }],
      ['what an empty report does', () => clickTestId('report-send-on-empty'), { send_on_empty: false }],
      ['the watchlists', () => click('watchlist-wl-1'), { watchlist_ids: ['wl-1'] }],
    ])('sends only what changed: %s', async (_what, change, body) => {
      mockPATCH.mockResolvedValue(ok(weekly))
      await openForm()
      await change()
      await submit()
      expect(mockPATCH.mock.calls).toEqual([[REPORT, { ...ofReport, body }]])
    })

    it('sends the weekday when a daily report becomes weekly', async () => {
      report = () => ok(makeReport({ id: 'r-1' }))
      mockPATCH.mockResolvedValue(ok(weekly))
      await openForm()
      expect(findTestId('report-weekday')).toBeNull()
      await choose('report-frequency', 'weekly')
      await choose('report-weekday', 'sunday')
      await submit()
      expect(patches()).toEqual([{ frequency: 'weekly', weekday: 'sunday' }])
    })

    it('keeps the seconds of a stored time that was not edited', async () => {
      report = () => ok({ ...weekly, scheduled_time: '08:00:30' })
      mockPATCH.mockResolvedValue(ok(weekly))
      await openForm()
      expect(getInput('report-time').value).toBe('08:00:30')
      // Without a step of one second, a time input refuses to edit them.
      expect(getInput('report-time').step).toBe('1')
      await setInputValue('report-name', 'Ops')
      await submit()
      expect(patches()).toEqual([{ name: 'Ops' }])
    })

    it('sends nothing when nothing changed', async () => {
      await openForm()
      await submit()
      expect(mockPATCH).not.toHaveBeenCalled()
      expect(findTestId('report-name')).toBeNull()
    })

    it('shows the answer, with the next run it brought, without loading the report again', async () => {
      mockPATCH.mockResolvedValue(
        ok({ ...weekly, name: 'Ops', weekday: 'friday', next_run_at: '2025-01-17T07:00:00Z' }),
      )
      await openForm()
      await setInputValue('report-name', 'Ops')
      await choose('report-weekday', 'friday')
      await submit()

      expect(findTestId('report-name')).toBeNull()
      expect(wrapper.get('h1').text()).toBe('Ops')
      expect(setting('Schedule')).toContain('Friday')
      const status = findTestId('report-status')!
      expect(status.getAttribute('role')).toBe('status')
      expect(status.textContent).toBe('Report saved. Next run: Jan 17, 2025, 8:00 AM GMT+1.')
      expect(callsTo(REPORT)).toHaveLength(1)
    })

    it.each([
      ['the same schedule', { name: 'Ops' }],
      ['a paused report', { status: 'paused' as const, next_run_at: '2025-01-17T07:00:00Z' }],
    ])('names no next run for %s', async (_what, answer) => {
      mockPATCH.mockResolvedValue(ok({ ...weekly, ...answer }))
      await openForm()
      await setInputValue('report-name', 'Ops')
      await submit()
      expect(findTestId('report-status')!.textContent).toBe('Report saved.')
    })

    // The report became daily in another session, so a weekday alone is refused every time.
    it('sends the frequency too once the server says that the report is daily by now', async () => {
      mockPATCH.mockResolvedValueOnce(
        problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.weekday', message: 'weekday applies only to a weekly report' }],
        }),
      )
      await openForm()
      await choose('report-weekday', 'friday')
      report = () => ok(makeReport({ id: 'r-1' }))
      await submit()
      const weekday = findTestId('report-weekday')!
      expect(document.activeElement).toBe(weekday)
      expect(document.getElementById(weekday.getAttribute('aria-describedby')!)!.textContent).toContain(
        'This report was changed to daily elsewhere. Save again to make it weekly.',
      )
      expect(setting('Schedule')).toContain('Daily')

      mockPATCH.mockResolvedValueOnce(ok({ ...weekly, weekday: 'friday' }))
      await submit()
      expect(patches()).toEqual([{ weekday: 'friday' }, { frequency: 'weekly', weekday: 'friday' }])
      expect(findTestId('report-name')).toBeNull()
    })

    // An equal text in the live region would not be announced a second time.
    it('drops the outcome of the last change when the form opens', async () => {
      mockPATCH.mockResolvedValue(ok({ ...weekly, name: 'Ops' }))
      await openForm()
      await setInputValue('report-name', 'Ops')
      await submit()
      const status = findTestId('report-status')!
      expect(status.textContent).toBe('Report saved.')
      // A dialog hides the page behind it from screen readers, except elements with aria-live.
      expect(status.getAttribute('aria-live')).toBe('polite')
      await click('edit-report')
      expect(status.textContent).toBe('')
    })

    it('says that the report is gone', async () => {
      mockPATCH.mockResolvedValue(problem(404, undefined, 'not found'))
      await openForm()
      await setInputValue('report-name', 'Ops')
      await submit()
      expect(findTestId('form-error')!.textContent).toBe('This report no longer exists.')
    })

    it.each([
      ['is lost', () => Promise.resolve(problem(503, undefined, 'Could not reach the server. Try again.')), 'Could not reach the server. Try again.'],
      ['breaks off', () => Promise.reject(new SyntaxError('x')), 'Could not save the report. Please try again.'],
    ])('keeps the form and loads the report again when the answer %s', async (_case, answer, text) => {
      mockPATCH.mockImplementation(answer)
      await openForm()
      await setInputValue('report-name', 'Ops')
      report = () => ok({ ...weekly, name: 'Ops' })
      await submit()
      expect(findTestId('form-error')!.textContent).toBe(text)
      expect(getInput('report-name').value).toBe('Ops')
      expect(wrapper.get('h1').text()).toBe('Ops')
    })

    // The server plans the next run again for each schedule field it is sent, so a due run is skipped.
    it('sends nothing again that a lost answer turns out to have saved', async () => {
      mockPATCH.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))
      await openForm()
      await setInputValue('report-time', '09:15')
      await setInputValue('report-name', 'Ops')
      report = () => ok({ ...weekly, scheduled_time: '09:15:00' })
      await submit()
      mockPATCH.mockResolvedValueOnce(ok({ ...weekly, name: 'Ops', scheduled_time: '09:15:00' }))
      await submit()
      expect(patches()).toEqual([{ name: 'Ops', scheduled_time: '09:15' }, { name: 'Ops' }])
    })

    it('leaves alone what another user changed before a lost answer, and keeps what was typed', async () => {
      mockPATCH.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))
      await openForm()
      await setInputValue('report-name', 'Ops')
      report = () => ok({ ...weekly, timezone: 'Mars/Olympus', weekday: 'friday', severity_threshold: 'low' })
      await submit()
      expect(getInput('report-name').value).toBe('Ops')
      expect((findTestId('report-timezone') as HTMLSelectElement).value).toBe('Mars/Olympus')
      expect((findTestId('report-weekday') as HTMLSelectElement).value).toBe('friday')
      mockPATCH.mockResolvedValueOnce(ok(weekly))
      await submit()
      expect(patches()).toEqual([{ name: 'Ops' }, { name: 'Ops' }])
    })

    describe('watchlists', () => {
      const limited = { ...weekly, watchlist_ids: ['wl-1', 'deadbeef-0000'] }
      const checked = (id: string) => getInput(`watchlist-${id}`).checked

      beforeEach(() => {
        report = () => ok(limited)
      })

      // The server refuses a list of watchlists with a deleted one in it.
      it('are not sent with another change, though one was deleted', async () => {
        mockPATCH.mockResolvedValue(ok({ ...limited, name: 'Ops' }))
        await openForm()
        expect([checked('wl-1'), checked('wl-2'), checked('deadbeef-0000')]).toEqual([true, false, true])
        await setInputValue('report-name', 'Ops')
        await submit()
        expect(patches()).toEqual([{ name: 'Ops' }])
      })

      it('lose a deleted one when it is unchecked, and the page then shows those that are left', async () => {
        mockPATCH.mockResolvedValue(ok({ ...limited, watchlist_ids: ['wl-1'] }))
        await openForm()
        expect(findTestId('report-watchlists')!.textContent).toContain('Uncheck them before you save another selection.')
        await click('watchlist-deadbeef-0000')
        await submit()
        expect(patches()).toEqual([{ watchlist_ids: ['wl-1'] }])
        expect(findTestId('report-watchlists-section')!.textContent).not.toContain('Deleted')
      })

      it('say that digests will cover all CVEs once the last one is unchecked', async () => {
        await openForm()
        const notice = findTestId('report-covers-all')!
        await click('watchlist-wl-1')
        expect(notice.textContent!.trim()).toBe('')
        await click('watchlist-deadbeef-0000')
        expect(notice.textContent).toContain('Digests will cover all CVEs')
      })

      it('are not replaced without a word when they were changed elsewhere', async () => {
        mockPATCH.mockResolvedValue(ok({ ...weekly, watchlist_ids: ['wl-2'] }))
        await openForm()
        await click('watchlist-wl-1')
        await click('watchlist-deadbeef-0000')
        await click('watchlist-wl-2')
        report = () => ok({ ...weekly, watchlist_ids: ['wl-3'] })
        await submit()
        expect(mockPATCH).not.toHaveBeenCalled()
        expect(findTestId('form-error')!.textContent).toContain('The watchlists of this report were changed elsewhere')
        await submit()
        expect(patches()).toEqual([{ watchlist_ids: ['wl-2'] }])
      })

      it('can be put back as they were, though they were changed elsewhere', async () => {
        const before = { ...weekly, watchlist_ids: ['wl-1'] }
        report = () => ok(before)
        mockPATCH.mockResolvedValue(ok(before))
        await openForm()
        await click('watchlist-wl-2')
        report = () => ok({ ...weekly, watchlist_ids: [] })
        await submit()
        expect(findTestId('form-error')!.textContent).toContain('changed elsewhere')
        await click('watchlist-wl-2')
        await submit()
        expect(patches()).toEqual([{ watchlist_ids: ['wl-1'] }])
      })

      it("are not called changed elsewhere for the form's own change whose answer was lost", async () => {
        report = () => ok({ ...weekly, watchlist_ids: ['wl-1'] })
        await openForm()
        await click('watchlist-wl-2')
        mockPATCH.mockImplementationOnce(async () => {
          report = () => ok({ ...weekly, watchlist_ids: ['wl-1', 'wl-2'] })
          return problem(503, undefined, 'Could not reach the server.')
        })
        await submit()
        await click('watchlist-wl-1')
        mockPATCH.mockResolvedValueOnce(ok({ ...weekly, watchlist_ids: ['wl-2'] }))
        await submit()
        expect(findTestId('form-error')).toBeNull()
        expect(patches()).toEqual([{ watchlist_ids: ['wl-1', 'wl-2'] }, { watchlist_ids: ['wl-2'] }])
      })

      it('are not replaced when the report cannot be read again', async () => {
        await openForm()
        await click('watchlist-deadbeef-0000')
        report = () => problem(500, undefined, 'internal error')
        await submit()
        expect(mockPATCH).not.toHaveBeenCalled()
        expect(findTestId('form-error')!.textContent).toBe('Could not save the report. Please try again.')
        expect([checked('wl-1'), checked('deadbeef-0000')]).toEqual([true, false])
      })

      it('cannot be changed while they are saved', async () => {
        const answer = hold(mockPATCH)
        await openForm()
        await click('watchlist-deadbeef-0000')
        await submit()
        expect(getInput('watchlist-wl-1').matches(':disabled')).toBe(true)
        await answer(ok({ ...limited, watchlist_ids: ['wl-1'] }))
      })

      it('are not replaced after the form was left while it read the report again', async () => {
        const auth = await open()
        await click('edit-report')
        await click('watchlist-deadbeef-0000')
        let answer!: (result: unknown) => void
        report = () => new Promise((resolve) => (answer = resolve))
        await submit()
        auth.setActiveOrg('org-2')
        await flushPromises()
        mockGET.mockResolvedValue(ok({ items: [] }))
        answer(ok(limited))
        await flushPromises()
        expect(mockPATCH).not.toHaveBeenCalled()
      })

      it('show which one was deleted when the server refuses the selection', async () => {
        mockPATCH.mockResolvedValue(
          problem(422, undefined, 'validation failed', {
            errors: [{ location: 'body.watchlist_ids', message: 'one or more watchlists do not exist' }],
          }),
        )
        report = () => ok({ ...weekly, watchlist_ids: ['wl-1'] })
        await openForm()
        await click('watchlist-wl-2')
        watchlists = () => ok({ items: [makeWatchlist({ id: 'wl-2', name: 'Lab' })] })
        await submit()
        const group = findTestId('report-watchlists')!.textContent
        expect(group).toContain('one or more watchlists do not exist')
        expect(group).toContain('Deleted watchlist (wl-1)')
        expect(findTestId('form-error')).toBeNull()
      })

      it('keep the edited selection, and send it, after a lost answer', async () => {
        mockPATCH.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))
        await openForm()
        await click('watchlist-deadbeef-0000')
        await submit()
        expect([checked('wl-1'), checked('deadbeef-0000')]).toEqual([true, false])
        mockPATCH.mockResolvedValueOnce(ok({ ...limited, watchlist_ids: ['wl-1'] }))
        await submit()
        expect(patches()).toEqual([{ watchlist_ids: ['wl-1'] }, { watchlist_ids: ['wl-1'] }])
      })
    })

    it('keeps the day shown with a change to weekly, though another user chose one too', async () => {
      report = () => ok(makeReport({ id: 'r-1' }))
      mockPATCH.mockResolvedValue(problem(503, undefined, 'Could not reach the server.'))
      await openForm()
      await choose('report-frequency', 'weekly')
      report = () => ok({ ...weekly, weekday: 'friday' })
      await submit()
      expect((findTestId('report-weekday') as HTMLSelectElement).value).toBe('monday')
      await submit()
      expect(patches().at(-1)).toEqual({ weekday: 'monday' })
    })
  })

  describe('pausing', () => {
    it('pauses with one request, and keeps focus on the button', async () => {
      const answer = hold(mockPATCH)
      await open()
      const button = findTestId('toggle-report') as HTMLButtonElement
      expect(button.textContent!.trim()).toBe('Pause')
      button.focus()
      button.click()
      button.click()
      await flushPromises()
      expect(WRITE_CONTROLS.map((id) => (findTestId(id) as HTMLButtonElement).disabled)).toEqual([true, true, true])
      loseFocus()
      await answer(ok({ ...weekly, status: 'paused' }))

      expect(mockPATCH.mock.calls).toEqual([[REPORT, { ...ofReport, body: { status: 'paused' } }]])
      expect(button.textContent!.trim()).toBe('Resume')
      expect(document.activeElement).toBe(button)
      expect(setting('Next run')).toBe('None while paused')
      expect(findTestId('report-status')!.textContent).toBe('Report paused.')
    })

    it.each([
      ['another', '2024-12-02T07:00:00Z'],
      ['the same', weekly.next_run_at],
    ])('resumes, and names the next run the server planned: %s as before the pause', async (_what, before) => {
      report = () => ok({ ...weekly, status: 'paused', next_run_at: before })
      mockPATCH.mockResolvedValue(ok(weekly))
      await open()
      await click('toggle-report')
      expect(patches()).toEqual([{ status: 'active' }])
      expect(findTestId('report-status')!.textContent).toBe('Report resumed. Next run: Jan 20, 2025, 8:00 AM GMT+1.')
    })

    it.each([
      ['a lower role', () => Promise.resolve(problem(403, undefined, 'member role required')), 'member role required', 1],
      ['a deleted report', () => Promise.resolve(problem(404, undefined, 'not found')), 'This report no longer exists.', 1],
      ['a lost answer', () => Promise.resolve(problem(503, undefined, 'Could not reach the server.')), 'Could not reach the server.', 2],
      ['a broken answer', () => Promise.reject(new Error('x')), 'Could not pause the report. Please try again.', 2],
    ])('shows why it failed: %s', async (_what, answer, text, loads) => {
      mockPATCH.mockImplementation(answer)
      await open()
      await click('toggle-report')
      expect(findTestId('action-error')!.textContent!.trim()).toBe(text)
      expect(findTestId('action-error')!.getAttribute('role')).toBe('alert')
      expect(setting('Status')).toBe('Active')
      expect(callsTo(REPORT)).toHaveLength(loads)

      mockPATCH.mockResolvedValue(ok({ ...weekly, status: 'paused' }))
      await click('toggle-report')
      expect(findTestId('action-error')).toBeNull()
    })
  })

  describe('pausing with a lost answer', () => {
    beforeEach(() => mockPATCH.mockResolvedValue(problem(503, undefined, 'Could not reach the server. Try again.')))

    // "Try again" would be beside a button that says Resume by then.
    it('says that it is paused when the report turns out to be', async () => {
      await open()
      report = () => ok({ ...weekly, status: 'paused' })
      await click('toggle-report')
      expect(setting('Status')).toBe('Paused')
      expect(findTestId('action-error')).toBeNull()
      expect(findTestId('report-status')!.textContent).toBe('Report paused.')
    })

    it('names the next run when the report turns out to be resumed', async () => {
      report = () => ok({ ...weekly, status: 'paused' })
      await open()
      report = () => ok(weekly)
      await click('toggle-report')
      expect(findTestId('report-status')!.textContent).toBe('Report resumed. Next run: Jan 20, 2025, 8:00 AM GMT+1.')
    })

    it('waits for the state of the report before the button can be used again', async () => {
      await open()
      let answer!: (result: unknown) => void
      report = () => new Promise((resolve) => (answer = resolve))
      await click('toggle-report')
      expect((findTestId('toggle-report') as HTMLButtonElement).disabled).toBe(true)
      answer(ok(weekly))
      await flushPromises()
      expect((findTestId('toggle-report') as HTMLButtonElement).disabled).toBe(false)
      expect(findTestId('action-error')!.textContent!.trim()).toBe('Could not reach the server. Try again.')
    })

    it('says only that the report is gone when it is', async () => {
      await open()
      report = () => problem(404, undefined, 'not found')
      await click('toggle-report')
      expect(wrapper.text()).toContain('Not found')
      expect(findTestId('action-error')).toBeNull()
    })
  })

  describe('deleting', () => {
    it.each([
      ['deleted', ok(undefined)],
      ['gone already', problem(404, undefined, 'not found')],
    ])('asks first, then goes to the list when it is %s', async (_what, answer) => {
      mockDELETE.mockResolvedValue(answer)
      await open()
      await click('delete-report')
      expect(bodyText()).toContain('Delete this report?')
      expect(mockDELETE).not.toHaveBeenCalled()
      mockGET.mockResolvedValue(ok({ items: [] }))
      await click('confirm-action')
      expect(mockDELETE.mock.calls).toEqual([[REPORT, ofReport]])
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/reports'))
    })

    it.each([
      ['refused', () => Promise.resolve(problem(403, undefined, 'member role required')), 'member role required'],
      ['lost', () => Promise.reject(new Error('x')), 'Could not delete the report. Please try again.'],
    ])('keeps the dialog open when it is %s', async (_what, answer, text) => {
      mockDELETE.mockImplementation(answer)
      await open()
      await click('delete-report')
      await click('confirm-action')
      expect(findTestId('confirm-error')!.textContent).toBe(text)
      expect(router.currentRoute.value.path).toBe('/reports/r-1')
    })
  })

  describe('channels', () => {
    it('warns that a report without channels reaches nobody, and adds one', async () => {
      mockPUT.mockResolvedValue(ok(undefined))
      await open()
      expect(findTestId('no-channels-bound')!.textContent!.trim()).toBe(
        'This report is sent to nobody until you add a channel.',
      )
      await click('bind-channel-ch-1')
      expect(mockPUT.mock.calls).toEqual([
        [`${BOUND}/{channel_id}`, { params: { path: { org_id: 'org-1', id: 'r-1', channel_id: 'ch-1' } } }],
      ])
      expect(findTestId('no-channels-bound')).toBeNull()
    })

    it('tells a viewer, who cannot add one, that the report has none', async () => {
      await open('viewer')
      expect(findTestId('no-channels-bound')!.textContent!.trim()).toBe(
        'This report has no channels, so it is sent to nobody.',
      )
      expect(mockGET.mock.calls.map(([path]) => path)).toEqual([REPORT, BOUND])
      expect(wrapper.find('a[href="/settings/channels"]').exists()).toBe(false)
    })

    it('are loaded once: neither an edit nor a pause loads them again', async () => {
      mockPATCH.mockResolvedValue(ok({ ...weekly, status: 'paused' }))
      await open()
      await click('toggle-report')
      expect(callsTo(BOUND)).toHaveLength(1)
      expect(callsTo(CHANNELS)).toHaveLength(1)
    })
  })
})
