// ABOUTME: Tests the list of CVEs a rule has matched: request parameters, filter, paging and wording.
// ABOUTME: Matches recorded while a rule was being activated are marked as not sent.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { makeAlertEvent, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { RouterLinkAnchor } from '@/__tests__/stubs'
import type { components } from '@/lib/api/schema'
import type { RuleStatus } from '@/lib/alertRules/status'

type Schemas = components['schemas']

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { GET: (...args: unknown[]) => mockGET(...args) } }))

import RuleMatches from '../RuleMatches.vue'

let wrapper: VueWrapper

async function mountMatches(hasWatchlists = false, ruleStatus: RuleStatus = 'activating') {
  wrapper = mount(RuleMatches, {
    attachTo: document.body,
    props: { ruleId: 'rule-001', ruleStatus, watchlistIds: hasWatchlists ? ['wl-1', 'wl-2'] : [] },
    global: { stubs: { RouterLink: RouterLinkAnchor } },
  })
  await flushPromises()
}
const lastQuery = () => (mockGET.mock.calls.at(-1)![1] as any).params.query
const press = async (testid: string) => {
  await wrapper.get(`[data-testid="${testid}"]`).trigger('click')
  await flushPromises()
}

describe('RuleMatches', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    mockGET.mockReset()
    mockGET.mockResolvedValue(ok({ items: [makeAlertEvent()] }))
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg()] })
    auth.setActiveOrg('org-1')
  })
  afterEach(() => wrapper.unmount())

  it('shows each match', async () => {
    mockGET.mockResolvedValue(
      ok({
        items: [
          makeAlertEvent({ id: 'e1', cve_id: 'CVE-2024-1', times_fired: 3 }),
          makeAlertEvent({ id: 'e2', cve_id: 'CVE-2024-2', last_match_state: false, suppress_delivery: true }),
        ],
      }),
    )
    await mountMatches()
    expect(mockGET).toHaveBeenCalledWith(
      '/orgs/{org_id}/alert-events',
      expect.objectContaining({
        params: { path: { org_id: 'org-1' }, query: { rule_id: 'rule-001', limit: 25 } },
      }),
    )
    const [first, second] = wrapper.findAll('tbody tr')
    expect(first!.get('a').attributes('href')).toBe('/cves/CVE-2024-1')
    expect(first!.text()).toContain('Open')
    expect(first!.text()).toContain('3')
    expect(first!.text()).not.toContain('Not sent')
    expect(second!.text()).toContain('Resolved')
    expect(second!.text()).toContain('Not sent')
  })

  describe('of a rule with watchlists', () => {
    type Item = Schemas['AlertEventWatchlistMatch']
    const item = (overrides: Partial<Item> = {}): Item => ({
      watchlist_id: 'wl-1',
      item_id: 'item-1',
      item_type: 'package',
      ecosystem: 'npm',
      package_name: 'lodash',
      ...overrides,
    })
    const event = (matched_watchlist_items: Item[], overrides = {}) =>
      makeAlertEvent({ ...overrides, rule: { name: 'Rule', deleted: false, matched_watchlist_items } })
    const cells = () => wrapper.findAll('[data-testid="matched-items"]')

    it('asks for the matched items and names each', async () => {
      mockGET.mockResolvedValue(
        ok({
          items: [
            event([
              item({ version: '4.17.20', verdict: 'affected' }),
              item({ item_id: 'i2', item_type: 'cpe', ecosystem: undefined, package_name: undefined, cpe: 'cpe:2.3:a:nginx:' }),
            ]),
          ],
        }),
      )
      await mountMatches(true)
      expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25, expand: 'rule' })
      expect(cells()[0]!.findAll('li').map((li) => li.text())).toEqual(['npm/lodash 4.17.20', 'cpe:2.3:a:nginx:'])
      expect(wrapper.text()).not.toContain('Not confirmed')
    })

    it('marks an item whose version the CVE data does not decide, and says what that means', async () => {
      mockGET.mockResolvedValue(
        ok({
          items: [event([item({ version: '5.0.0', verdict: 'cannot_evaluate', reason: 'cna_cannot_clear' })])],
        }),
      )
      await mountMatches(true)
      expect(cells()[0]!.text()).toContain('Not confirmed')
      expect(wrapper.text()).toContain('it is not known whether this version is affected')
    })

    it('identifies the version whose release line was not assessed', async () => {
      const django = item({
        ecosystem: 'PyPI',
        package_name: 'django',
        version: '3.2.25',
        verdict: 'cannot_evaluate',
        reason: 'version_not_assessed',
      })
      mockGET.mockResolvedValue(ok({ items: [event([django])] }))
      await mountMatches(true)
      expect(cells()[0]!.text()).toContain('PyPI/django 3.2.25 Version not assessed')
    })

    it('shows a few items of many, those that are affected first', async () => {
      const unsure = ['1.0.0', '2.0.0', '3.0.0'].map((version, i) =>
        item({ item_id: `u${i}`, version, verdict: 'cannot_evaluate' }),
      )
      mockGET.mockResolvedValue(
        ok({ items: [event([...unsure, item({ item_id: 'a', version: '4.0.0', verdict: 'affected' })])] }),
      )
      await mountMatches(true)
      expect(cells()[0]!.findAll('li').map((li) => li.text())).toEqual([
        'npm/lodash 4.0.0',
        'npm/lodash 1.0.0 Not confirmed',
        'npm/lodash 2.0.0 Not confirmed',
        'and 1 more',
      ])
    })

    it('says that the items are those of now, not of when the rule fired', async () => {
      mockGET.mockResolvedValue(ok({ items: [event([item()])] }))
      await mountMatches(true)
      expect(wrapper.findAll('th').map((th) => th.text())).toContain('Matching items now')
    })

    it('are loaded again for other watchlists, on the same page of the same filter', async () => {
      mockGET.mockResolvedValue(ok({ items: [event([item()])], next_cursor: 'page-2' }))
      await mountMatches(true)
      await wrapper.get('[data-testid="matches-filter"]').setValue('false')
      await flushPromises()
      await wrapper.findAll('button').find((b) => b.text().includes('Next'))!.trigger('click')
      await flushPromises()
      const link = wrapper.get<HTMLElement>('a[href^="/cves/"]').element
      link.focus()
      const before = mockGET.mock.calls.length

      await wrapper.setProps({ watchlistIds: ['wl-2', 'wl-1'] })
      await flushPromises()
      expect(mockGET).toHaveBeenCalledTimes(before)

      // The scan ends with the same answer that brings the other watchlists.
      mockGET.mockResolvedValue(ok({ items: [event([item({ package_name: 'fastify' })])], next_cursor: 'page-3' }))
      await wrapper.setProps({ watchlistIds: ['wl-3'], ruleStatus: 'active' })
      expect(cells()[0]!.text()).toBe('Loading...')
      await flushPromises()
      expect(cells()[0]!.text()).toContain('npm/fastify')
      expect(mockGET).toHaveBeenCalledTimes(before + 1)
      expect(lastQuery()).toMatchObject({ last_match_state: 'false', cursor: 'page-2', expand: 'rule' })
      expect(document.activeElement).toBe(link)
    })

    it('are not shown when they could not be loaded for other watchlists', async () => {
      mockGET.mockResolvedValueOnce(ok({ items: [event([item()])] }))
      await mountMatches(true)
      mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
      await wrapper.setProps({ watchlistIds: ['wl-3'] })
      await flushPromises()
      expect(cells()[0]!.text()).toBe('Not loaded')
      expect(wrapper.text()).toContain('could not be refreshed')
    })

    it('says when no item matches any more', async () => {
      mockGET.mockResolvedValue(ok({ items: [event([], { last_match_state: false })] }))
      await mountMatches(true)
      expect(cells()[0]!.text()).toBe('None')
    })
  })

  it('has no column for items when the rule has no watchlists', async () => {
    await mountMatches()
    expect(wrapper.find('[data-testid="matched-items"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Matching items')
  })

  it('says what a row and "Not sent" mean', async () => {
    await mountMatches()
    expect(wrapper.text()).toContain('A CVE that changes and still matches gets another row.')
    expect(wrapper.text()).toContain('found by a scan of the existing CVEs, or while the organization was suspended')
  })

  it('does not say that nothing matched on a later page that is empty by now', async () => {
    mockGET.mockResolvedValueOnce(ok({ items: [makeAlertEvent()], next_cursor: 'c1' })).mockResolvedValue(ok({ items: [] }))
    await mountMatches()
    await press('next-page')
    expect(wrapper.text()).toContain('No more matches.')
    expect(wrapper.text()).not.toContain('No matches yet.')
    await press('prev-page')
    expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25 })
  })

  it('filters, and starts again at the first page', async () => {
    mockGET.mockResolvedValue(ok({ items: [makeAlertEvent()], next_cursor: 'c1' }))
    await mountMatches()
    await press('next-page')
    expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25, cursor: 'c1' })
    await press('prev-page')
    expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25 })
    await press('next-page')

    mockGET.mockResolvedValue(ok({ items: [] }))
    await wrapper.get('[data-testid="matches-filter"]').setValue('false')
    await flushPromises()
    expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25, last_match_state: 'false' })
    expect(wrapper.text()).toContain('No resolved matches.')
    await wrapper.get('[data-testid="matches-filter"]').setValue('true')
    await flushPromises()
    expect(lastQuery()).toEqual({ rule_id: 'rule-001', limit: 25, last_match_state: 'true' })
  })

  it('says when there is none', async () => {
    mockGET.mockResolvedValue(ok({ items: [] }))
    await mountMatches()
    expect(wrapper.text()).toContain('No matches yet.')
  })

  it('shows a failure and loads again on request', async () => {
    mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
    await mountMatches()
    expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load')
    await press('retry')
    expect(wrapper.text()).toContain('CVE-2024-12345')
  })

  it.each([
    ['active', 'disabled'],
    ['disabled', 'activating'],
  ] as const)('does not load again when the rule goes from %s to %s, which records no match', async (from, to) => {
    await mountMatches()
    await wrapper.setProps({ ruleStatus: from })
    await flushPromises()
    mockGET.mockClear()
    await wrapper.setProps({ ruleStatus: to })
    expect(mockGET).not.toHaveBeenCalled()
  })

  it('loads again when a scan ends, with the rows on screen', async () => {
    await mountMatches()
    let answer!: (result: unknown) => void
    mockGET.mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)))
    await wrapper.setProps({ ruleStatus: 'active' })
    expect(mockGET).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('CVE-2024-12345')
    answer(ok({ items: [makeAlertEvent({ cve_id: 'CVE-2025-9' })] }))
    await flushPromises()
    expect(wrapper.text()).toContain('CVE-2025-9')
  })
})
