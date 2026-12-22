// ABOUTME: Tests the preview of a rule: its request, its wording, and each way it can fail.
// ABOUTME: The counts are an estimate of matching CVEs, and must never read as a number of alerts.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import type { components } from '@/lib/api/schema'
import { PROBLEM_DRY_RUN_BUSY, PROBLEM_DRY_RUN_TIME_LIMIT, PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { makeDryRun, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { RouterLinkAnchor } from '@/__tests__/stubs'

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { POST: (...args: unknown[]) => mockPOST(...args) } }))

import DryRunPanel from '../DryRunPanel.vue'

const query = { logic: 'and' as const, conditions: [{ field: 'severity', operator: 'eq', value: 'high' }] }
const other = { logic: 'and' as const, conditions: [{ field: 'severity', operator: 'eq', value: 'low' }] }

type Lookback = components['schemas']['DryRunLookback']

function lookback(overrides: Partial<Lookback> = {}): Lookback {
  return {
    days: 30,
    since: '2026-11-22T00:00:00Z',
    basis: 'current_data_published_in_window',
    partial: false,
    total: 1234,
    per_week: [
      { week_start: '2026-12-07', count: 1200 },
      { week_start: '2026-12-14', count: 34 },
    ],
    by_severity: { critical: 4, high: 1230, medium: 0, low: 0, none: 0, unknown: 0 },
    in_cisa_kev: 7,
    samples: ['CVE-2026-1', 'CVE-2026-2'],
    ...overrides,
  }
}
const answer = (overrides: Partial<Lookback> = {}) => ok(makeDryRun({ lookback: lookback(overrides) }))
const busy = () => problem(503, PROBLEM_DRY_RUN_BUSY, 'all dry-run slots are in use', { headers: { 'Retry-After': '2' } })

let wrapper: VueWrapper

function mountPanel(props: Record<string, unknown> = {}) {
  wrapper = mount(DryRunPanel, {
    attachTo: document.body,
    props: { query, blocked: false, watchlistIds: ['wl-1'], ...props },
    global: { stubs: { RouterLink: RouterLinkAnchor } },
  })
}
const get = (testid: string) => wrapper.get(`[data-testid="${testid}"]`)
async function run() {
  await get('preview-form').trigger('submit')
  await vi.advanceTimersByTimeAsync(0)
}
const body = () => (mockPOST.mock.calls.at(-1)![1] as any).body
async function chooseDays(text: string) {
  await get('preview-window').setValue('other')
  await get('preview-days').setValue(text)
}

describe('DryRunPanel', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    localStorage.clear()
    mockPOST.mockReset()
    mockPOST.mockResolvedValue(answer())
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg()] })
    auth.setActiveOrg('org-1')
  })
  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
  })

  it('names the scrolling list of weeks, which takes keyboard focus', async () => {
    mountPanel()
    await run()
    const scroller = wrapper.get('[tabindex="0"]')
    expect(scroller.attributes('role')).toBe('region')
    expect(scroller.attributes('aria-label')).toBe('Matching CVEs per week')
  })

  it('sends nothing until it is asked, then the draft and 30 days', async () => {
    mountPanel()
    await vi.advanceTimersByTimeAsync(5000)
    expect(mockPOST).not.toHaveBeenCalled()
    await run()
    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/alert-rules/dry-run',
      expect.objectContaining({
        params: { path: { org_id: 'org-1' } },
        body: { ...query, watchlist_ids: ['wl-1'], lookback_days: 30 },
      }),
    )
  })

  it('says how many CVEs match, and never speaks of alerts', async () => {
    mountPanel()
    await run()
    expect(get('preview-summary').text()).toBe('1,234 CVEs published in the last 30 days match this rule.')
    const text = wrapper.text()
    expect(text).toContain('7')
    expect(text).toContain('Dec 7, 2026')
    expect(text).toContain('1,200')
    expect(text).toMatch(/high\s*1,230/i)
    expect(wrapper.findAll('a').map((a) => a.attributes('href'))).toEqual(['/cves/CVE-2026-1', '/cves/CVE-2026-2'])
    expect(text).not.toMatch(/alert|notif/i)
  })

  it.each([
    [{ total: 1, days: 1 }, '1 CVE published in the last day matches this rule.'],
    [{ total: 0, days: 7, samples: [] }, '0 CVEs published in the last 7 days match this rule.'],
  ])('words %j', async (overrides, text) => {
    mockPOST.mockResolvedValue(answer(overrides))
    mountPanel()
    await run()
    expect(get('preview-summary').text()).toBe(text)
  })

  it('gives no number for a rule that is too broad', async () => {
    mockPOST.mockResolvedValue(
      ok(makeDryRun({ lookback: { days: 30, since: '2026-11-22T00:00:00Z', basis: 'current_data_published_in_window', partial: true } })),
    )
    mountPanel()
    await run()
    expect(get('preview-summary').text()).toBe('This rule is too broad to estimate.')
    expect(wrapper.find('[data-testid="preview-details"]').exists()).toBe(false)
  })

  it('leaves out what the server says of the whole corpus', async () => {
    mockPOST.mockResolvedValue(ok(makeDryRun({ partial: true, match_count: 0, sample_cves: ['CVE-1999-1'], lookback: lookback() })))
    mountPanel()
    await run()
    expect(get('preview-summary').text()).toContain('1,234 CVEs')
    expect(wrapper.text()).not.toContain('CVE-1999-1')
  })

  it.each([['7', 7], ['90', 90]])('offers %s days', async (option, days) => {
    mountPanel()
    await get('preview-window').setValue(option)
    await run()
    expect(body().lookback_days).toBe(days)
  })

  it.each([['1', 1], ['365', 365], [' 45 ', 45]])('takes another number, "%s"', async (text, days) => {
    mountPanel()
    await chooseDays(text)
    await run()
    expect(body().lookback_days).toBe(days)
  })

  it.each(['0', '366', '1.5', '', 'ten', '-3', '1e2'])('refuses "%s" without a request', async (text) => {
    mountPanel()
    await chooseDays(text)
    await run()
    expect(mockPOST).not.toHaveBeenCalled()
    expect(get('preview-days').attributes('aria-invalid')).toBe('true')
    expect(wrapper.text()).toContain('Enter a whole number from 1 to 365.')
    expect(document.activeElement).toBe(get('preview-days').element)
    await get('preview-days').setValue('5')
    expect(wrapper.text()).not.toContain('Enter a whole number')
  })

  it.each([{ query: null, blocked: true }, { blocked: true }])('asks the page to show the errors of a blocked query (%j)', async (props) => {
    mountPanel(props)
    await run()
    expect(mockPOST).not.toHaveBeenCalled()
    expect(wrapper.emitted('refused')).toEqual([[[]]])
  })

  describe('after a change', () => {
    const OUTDATED = 'The rule has changed since this preview.'

    it.each([
      ['the query', { query: other }],
      ['the watchlists', { watchlistIds: [] }],
      ['the query, now unfinished', { query: null, blocked: true }],
    ])('of %s marks the result, and unmarks it when it is undone', async (_what, props) => {
      mountPanel()
      await run()
      expect(wrapper.text()).not.toContain(OUTDATED)
      await wrapper.setProps(props)
      expect(wrapper.text()).toContain(OUTDATED)
      await wrapper.setProps({ query: structuredClone(query), blocked: false, watchlistIds: ['wl-1'] })
      expect(wrapper.text()).not.toContain(OUTDATED)
    })

    it('during the request marks the result too', async () => {
      let resolve!: (result: unknown) => void
      mockPOST.mockImplementationOnce(() => new Promise((r) => (resolve = r)))
      mountPanel()
      await run()
      await wrapper.setProps({ query: other })
      resolve(answer())
      await vi.advanceTimersByTimeAsync(0)
      expect(wrapper.text()).toContain(OUTDATED)
    })
  })

  describe('failures', () => {
    it('waits as long as a busy server asks, and tries once more', async () => {
      mockPOST.mockResolvedValueOnce(busy())
      mountPanel()
      await run()
      expect(mockPOST).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1999)
      expect(mockPOST).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1)
      expect(mockPOST).toHaveBeenCalledTimes(2)
      expect(get('preview-summary').text()).toContain('1,234')
    })

    it('reports a server that is still busy', async () => {
      mockPOST.mockResolvedValue(busy())
      mountPanel()
      await run()
      await vi.advanceTimersByTimeAsync(60_000)
      expect(mockPOST).toHaveBeenCalledTimes(2)
      expect(get('preview-summary').text()).toBe('Estimate unavailable: the server is busy. Try again in a moment.')
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    })

    it('does not try again when the page is left while it waits', async () => {
      mockPOST.mockResolvedValue(busy())
      mountPanel()
      await run()
      wrapper.unmount()
      await vi.advanceTimersByTimeAsync(60_000)
      expect(mockPOST).toHaveBeenCalledTimes(1)
      mountPanel()
    })

    it.each([
      [503, PROBLEM_DRY_RUN_TIME_LIMIT, 'the dry run took too long'],
      [429, PROBLEM_RATE_LIMITED, 'rate limit exceeded'],
    ])('reports %s %s with the reason, once', async (status, type, detail) => {
      mockPOST.mockResolvedValue(problem(status, type, detail))
      mountPanel()
      await run()
      await vi.advanceTimersByTimeAsync(60_000)
      expect(mockPOST).toHaveBeenCalledTimes(1)
      expect(get('preview-summary').text()).toBe(`Estimate unavailable: ${detail}`)
    })

    it('reports a request that did not get through, and replaces the earlier result', async () => {
      mountPanel()
      await run()
      mockPOST.mockRejectedValue(new Error('Network error'))
      await run()
      expect(get('preview-summary').text()).toBe('Estimate unavailable. Please try again.')
      expect(wrapper.find('[data-testid="preview-details"]').exists()).toBe(false)
    })

    it('hands the messages about conditions to the page, and keeps the others', async () => {
      mockPOST.mockResolvedValue(
        problem(422, undefined, 'validation failed', {
          errors: [
            { location: 'body.conditions[0].value', message: 'bad value' },
            { location: 'body.watchlist_ids', message: 'watchlist not found' },
          ],
        }),
      )
      mountPanel()
      await run()
      expect(wrapper.emitted('refused')).toEqual([[[{ location: 'conditions[0].value', message: 'bad value' }]]])
      expect(get('preview-summary').text()).toContain('watchlist not found')
      expect(get('preview-summary').text()).not.toContain('bad value')
    })
  })
})
