// ABOUTME: Tests for the report list and the creation of a report.
// ABOUTME: Covers the page states, roles, org switches, the exact create requests and every refusal of one.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import {
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  loseFocus,
  pressEscape,
  setInputValue,
} from '@/__tests__/dom'
import { makeReport, makeWatchlist, ok, problem } from '@/__tests__/fixtures'
import { mountAt, signIn } from '@/__tests__/page'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import '@/views/reports/ReportDetailView.vue'
import '@/views/reports/ReportListView.vue'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
  },
}))

const LIST = '/orgs/{org_id}/reports'
const REPORT = '/orgs/{org_id}/reports/{id}'
const WATCHLISTS = '/orgs/{org_id}/watchlists'

let wrapper: VueWrapper
let router: Router

async function open(role = 'member') {
  const auth = signIn(role)
  ;({ wrapper, router } = await mountAt('/reports'))
  return auth
}

async function openForm() {
  await clickTestId('new-report')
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

const listCalls = () => mockGET.mock.calls.filter(([path]) => path === LIST)

describe('ReportListView', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    // The report that a creation opens, beside the lists.
    mockGET.mockImplementation(async (path) => {
      if (path === REPORT) return ok(makeReport({ id: 'r-9' }))
      if (path === WATCHLISTS) return ok({ items: [makeWatchlist({ id: 'wl-1', name: 'Production' })] })
      return ok({ items: [] })
    })
    vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions').mockReturnValue({
      timeZone: 'Europe/Berlin',
    } as Intl.ResolvedDateTimeFormatOptions)
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
    vi.restoreAllMocks()
  })

  describe('list', () => {
    it('says that it is loading, under its heading', async () => {
      mockGET.mockReturnValue(new Promise(() => {}))
      await open()
      expect(wrapper.get('h1').text()).toBe('Reports')
      expect(wrapper.text()).toContain('Loading reports...')
    })

    it('shows when each report runs, with the next run in its own time zone', async () => {
      mockGET.mockResolvedValue(
        ok({
          items: [
            makeReport({ id: 'r-1', name: 'Morning <b>x</b>', next_run_at: '2025-01-16T09:00:00Z' }),
            makeReport({
              id: 'r-2',
              name: 'Week',
              frequency: 'weekly',
              weekday: 'monday',
              scheduled_time: '08:00:00',
              timezone: 'America/New_York',
              next_run_at: '2025-01-20T13:00:00Z',
            }),
            makeReport({ id: 'r-3', name: 'Old', status: 'paused', next_run_at: '2024-02-01T09:00:00Z' }),
          ],
        }),
      )
      await open('viewer')

      expect(mockGET.mock.calls).toEqual([
        [LIST, { params: { path: { org_id: 'org-1' } }, signal: expect.any(AbortSignal) }],
      ])
      const rows = wrapper.findAll('tbody tr').map((row) => row.findAll('td').map((cell) => cell.text()))
      expect(rows).toEqual([
        ['Morning <b>x</b>', 'Daily at 9:00 AM, UTC', 'Jan 16, 2025, 9:00 AM UTC', 'Active'],
        ['Week', 'Weekly on Monday at 8:00 AM, America/New_York', 'Jan 20, 2025, 8:00 AM EST', 'Active'],
        ['Old', 'Daily at 9:00 AM, UTC', 'None while paused', 'Paused'],
      ])
      expect(wrapper.get('tbody a').attributes('href')).toBe('/reports/r-1')
    })

    // In a narrow window the table scrolls, and only the names are in view.
    it('marks a report whose last run failed, in words beside its name', async () => {
      mockGET.mockResolvedValue(
        ok({
          items: [
            makeReport({ id: 'r-1', last_failure: { at: '2025-01-15T09:00:00Z', cause: 'timeout' } }),
            makeReport({ id: 'r-2' }),
          ],
        }),
      )
      await open('viewer')
      const names = wrapper.findAll('tbody tr').map((row) => row.get('td').text())
      expect(names.map((text) => text.includes('Run failed'))).toEqual([true, false])
    })

    it.each([
      ['owner', true],
      ['admin', true],
      ['member', true],
      ['viewer', false],
    ])('offers a %s to create a report: %s', async (role, offered) => {
      await open(role)
      expect(wrapper.text()).toContain('No reports yet')
      expect(findTestId('new-report') !== null).toBe(offered)
    })

    it('shows a failure and loads again on request', async () => {
      mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
      await open()
      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load reports. Please try again.')
      expect(findTestId('new-report')).toBeNull()

      mockGET.mockResolvedValueOnce(ok({ items: [makeReport({ name: 'Morning' })] }))
      await clickTestId('retry')
      await flushPromises()
      expect(listCalls()).toHaveLength(2)
      expect(wrapper.text()).toContain('Morning')
    })

    it.each([
      ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'Organization suspended'],
      ['forbidden', problem(403, undefined, 'not a member'), 'You do not have access to this page'],
    ])('shows no controls when it is %s', async (_state, answer, title) => {
      mockGET.mockResolvedValue(answer)
      await open('owner')
      expect(wrapper.text()).toContain(title)
      expect(findTestId('new-report')).toBeNull()
    })

    it('loads the reports of another org, and closes the form, when the org changes', async () => {
      const auth = await open()
      await openForm()
      mockGET.mockResolvedValue(ok({ items: [makeReport({ name: 'Other org' })] }))
      auth.setActiveOrg('org-2')
      await flushPromises()

      expect(mockGET).toHaveBeenLastCalledWith(LIST, {
        params: { path: { org_id: 'org-2' } },
        signal: expect.any(AbortSignal),
      })
      expect(wrapper.text()).toContain('Other org')
      expect(findTestId('report-name')).toBeNull()
    })
  })

  describe('creating', () => {
    it("creates a daily report in the browser's time zone, then opens it", async () => {
      mockPOST.mockResolvedValue(ok(makeReport({ id: 'r-9' })))
      await open()
      await openForm()
      expect(findTestId('report-weekday')).toBeNull()
      await setInputValue('report-name', ' Morning ')
      await submit()

      expect(mockPOST.mock.calls).toEqual([
        [
          LIST,
          {
            params: { path: { org_id: 'org-1' } },
            body: {
              name: 'Morning',
              frequency: 'daily',
              scheduled_time: '08:00',
              timezone: 'Europe/Berlin',
              severity_threshold: null,
              send_on_empty: true,
              watchlist_ids: [],
              ai_summary: false,
            },
          },
        ],
      ])
      await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/reports/r-9'))
    })

    it('creates a weekly report with every other choice', async () => {
      mockPOST.mockResolvedValue(ok(makeReport({ id: 'r-9' })))
      await open()
      await openForm()
      await setInputValue('report-name', 'Week')
      await choose('report-frequency', 'weekly')
      await choose('report-weekday', 'friday')
      await setInputValue('report-time', '17:30')
      await choose('report-timezone', 'UTC')
      await choose('report-severity', 'high')
      await clickTestId('report-send-on-empty')
      await clickTestId('watchlist-wl-1')
      await submit()

      expect((mockPOST.mock.calls[0]![1] as { body: unknown }).body).toEqual({
        name: 'Week',
        frequency: 'weekly',
        weekday: 'friday',
        scheduled_time: '17:30',
        timezone: 'UTC',
        severity_threshold: 'high',
        send_on_empty: false,
        watchlist_ids: ['wl-1'],
        ai_summary: false,
      })
    })

    // The API stores ai_summary without using it.
    it('offers no AI summary', async () => {
      await open()
      await openForm()
      expect(document.body.textContent).not.toMatch(/summary|\bAI\b/i)
    })

    it('says what no selected watchlist means', async () => {
      await open()
      await openForm()
      const group = findTestId('report-watchlists')!
      const described = group.getAttribute('aria-describedby')!.split(' ')
      expect(described.map((id) => document.getElementById(id)!.textContent).join(' ')).toContain(
        'With none selected, it covers all CVEs.',
      )
    })

    it('asks for a name and a time before it sends anything', async () => {
      await open()
      await openForm()
      await setInputValue('report-name', '  ')
      await setInputValue('report-time', '')
      await submit()

      expect(mockPOST).not.toHaveBeenCalled()
      expect(document.activeElement).toBe(getInput('report-name'))
      for (const [id, text] of [
        ['report-name', 'Enter a name.'],
        ['report-time', 'Enter a time.'],
      ] as const) {
        const describedBy = getInput(id).getAttribute('aria-describedby')!
        expect(document.getElementById(describedBy)!.textContent!.trim()).toBe(text)
      }
    })

    it('drops each message once its field is filled in, and keeps the other', async () => {
      await open()
      await openForm()
      await setInputValue('report-time', '')
      await submit()

      await setInputValue('report-name', ' ')
      await flushPromises()
      expect(findTestId('report-name-error')!.textContent!.trim()).toBe('Enter a name.')

      await setInputValue('report-name', 'M')
      await flushPromises()
      expect(findTestId('report-name-error')).toBeNull()
      expect(getInput('report-name').getAttribute('aria-invalid')).toBeNull()
      expect(findTestId('report-time-error')!.textContent!.trim()).toBe('Enter a time.')

      // An emptied field is told of by the next save.
      await setInputValue('report-name', '')
      await flushPromises()
      expect(findTestId('report-name-error')).toBeNull()

      await setInputValue('report-time', '09:00')
      await flushPromises()
      expect(findTestId('report-time-error')).toBeNull()
    })

    it('focuses the time when only that is missing', async () => {
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      await setInputValue('report-time', '')
      await submit()
      expect(document.activeElement).toBe(getInput('report-time'))
    })

    it('takes a name as long as the API does, and explains what a severity leaves out', async () => {
      await open()
      await openForm()
      expect(getInput('report-name').maxLength).toBe(255)
      const describedBy = findTestId('report-severity')!.getAttribute('aria-describedby')!
      expect(document.getElementById(describedBy)!.textContent).toContain('leaves out CVEs that have no severity yet')
    })

    it.each([
      ['body.name', 'report-name'],
      ['body.scheduled_time', 'report-time'],
      ['body.timezone', 'report-timezone'],
      ['body.frequency', 'report-frequency'],
      ['body.weekday', 'report-weekday'],
      ['body.severity_threshold', 'report-severity'],
      ['body.watchlist_ids', 'watchlist-wl-1'],
    ])('shows a refusal of %s at its field and focuses it', async (location, id) => {
      mockPOST.mockResolvedValue(
        problem(422, undefined, 'validation failed', { errors: [{ location, message: 'the reason' }] }),
      )
      await open()
      await openForm()
      await setInputValue('report-name', 'Week')
      await choose('report-frequency', 'weekly')
      await submit()

      const field = findTestId(id)!
      expect(field.getAttribute('aria-invalid')).toBe('true')
      const describedBy = field.closest('[aria-describedby]')!.getAttribute('aria-describedby')!.split(' ')
      expect(describedBy.map((part) => document.getElementById(part)?.textContent).join(' ')).toContain('the reason')
      expect(document.activeElement).toBe(field)
      expect(findTestId('form-error')).toBeNull()
    })

    it('shows a name that is in use at the name, and keeps what was typed', async () => {
      mockPOST.mockResolvedValue(problem(409, undefined, 'a report with this name already exists'))
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      await submit()

      expect(getInput('report-name').value).toBe('Morning')
      expect(getInput('report-name').getAttribute('aria-invalid')).toBe('true')
      expect(document.body.textContent).toContain('a report with this name already exists')
      expect(document.activeElement).toBe(getInput('report-name'))
      expect(findTestId('form-error')).toBeNull()
    })

    it.each([
      ['a lower role', problem(403, undefined, 'member role required'), 'member role required'],
      ['the request limit', problem(429, undefined, 'rate limit exceeded'), 'rate limit exceeded'],
    ])('shows a refusal that no field explains in the form: %s', async (_what, answer, text) => {
      mockPOST.mockResolvedValue(answer)
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      await submit()

      expect(findTestId('form-error')!.textContent).toBe(text)
      expect(findTestId('form-error')!.getAttribute('role')).toBe('alert')
      expect(router.currentRoute.value.path).toBe('/reports')
    })

    // Creating again would only find the name in use.
    it.each([
      ['is lost', () => Promise.resolve(problem(503, undefined, 'Could not reach the server.'))],
      ['breaks off', () => Promise.reject(new SyntaxError('Unexpected end of JSON input'))],
    ])('looks at the list again when the answer %s, and says what may have happened', async (_case, answer) => {
      mockPOST.mockImplementation(answer)
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      mockGET.mockResolvedValue(ok({ items: [makeReport({ name: 'Morning' })] }))
      await submit()

      expect(findTestId('form-error')!.textContent).toContain('may have been created all the same')
      expect(wrapper.get('tbody').text()).toContain('Morning')
      expect(getInput('report-name').value).toBe('Morning')
    })

    it('sends one request, and stays open, while it runs', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      const save = findTestId('save-report') as HTMLButtonElement
      save.focus()
      await submit()
      await submit()
      await pressEscape()
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledTimes(1)
      expect(save.disabled).toBe(true)
      expect((findTestId('cancel-report') as HTMLButtonElement).disabled).toBe(true)
      expect(save.textContent!.trim()).toBe('Creating...')
      loseFocus()
      answer(problem(403, undefined, 'member role required'))
      await flushPromises()
      expect(document.activeElement).toBe(save)
    })

    it('forgets what was typed once it is closed', async () => {
      await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      await clickTestId('cancel-report')
      await flushPromises()
      await clickTestId('confirm-action')
      await flushPromises()
      expect(findTestId('report-name')).toBeNull()
      await openForm()
      expect(getInput('report-name').value).toBe('')
    })

    it('opens no report that is answered after another org was opened', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
      const auth = await open()
      await openForm()
      await setInputValue('report-name', 'Morning')
      await submit()
      auth.setActiveOrg('org-2')
      await flushPromises()
      answer(ok(makeReport({ id: 'r-9' })))
      await flushPromises()
      expect(router.currentRoute.value.path).toBe('/reports')

      // The request that was running does not keep the form of the other org from closing.
      await openForm()
      await pressEscape()
      await flushPromises()
      expect(findTestId('report-name')).toBeNull()
    })
  })
})
