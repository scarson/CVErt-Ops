// ABOUTME: Tests the list of CVEs a rule has matched: request parameters, filter, paging and wording.
// ABOUTME: Matches recorded while a rule was being activated are marked as not sent.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { makeAlertEvent, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { RouterLinkAnchor } from '@/__tests__/stubs'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { GET: (...args: unknown[]) => mockGET(...args) } }))

import RuleMatches from '../RuleMatches.vue'

let wrapper: VueWrapper

async function mountMatches() {
  wrapper = mount(RuleMatches, {
    attachTo: document.body,
    props: { ruleId: 'rule-001', ruleStatus: 'activating' },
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
