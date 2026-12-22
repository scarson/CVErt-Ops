// ABOUTME: Tests the alert rule list inside a real router: its states, status filter, paging and roles.
// ABOUTME: The filter lives in the URL, so back and forward in the browser follow it.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import { makeAlertRule, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { GET: (...args: unknown[]) => mockGET(...args) } }))

// Imported here so that loading it does not count against the first test's time.
import '@/views/alertRules/AlertRuleListView.vue'
import { routes } from '@/router'

let wrapper: VueWrapper
let router: Router

async function openPage(path = '/alert-rules', role = 'member') {
  const auth = useAuthStore()
  auth.user = makeUser({ orgs: [makeOrg({ role }), makeOrg({ org_id: 'org-2', name: 'Other', role })] })
  auth.setActiveOrg('org-1')
  router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(path)
  wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [router] } })
  await flushPromises()
}

const page = (items = [makeAlertRule()], next_cursor?: string) => ok({ items, next_cursor })
const calls = () => mockGET.mock.calls.map((c) => c[1] as any)
const lastParams = () => calls().at(-1).params
const get = (testid: string) => wrapper.get<HTMLSelectElement>(`[data-testid="${testid}"]`)
const has = (testid: string) => wrapper.find(`[data-testid="${testid}"]`).exists()
async function press(testid: string) {
  await get(testid).trigger('click')
  await flushPromises()
}

describe('AlertRuleListView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    mockGET.mockReset()
    mockGET.mockResolvedValue(page())
  })
  afterEach(() => wrapper.unmount())

  it('says that it is loading', async () => {
    mockGET.mockReturnValue(new Promise(() => {}))
    await openPage()
    expect(wrapper.get('h1').text()).toBe('Alert Rules')
    expect(wrapper.text()).toContain('Loading alert rules...')
  })

  it('shows each rule', async () => {
    mockGET.mockResolvedValue(
      page([
        makeAlertRule({
          id: 'r1',
          name: '<b>Bold</b>',
          status: 'activating',
          logic: 'or',
          conditions: [
            { field: 'severity', operator: 'eq', value: 'high' },
            { field: 'in_cisa_kev', operator: 'eq', value: true },
          ],
          watchlist_ids: ['a', 'b'],
        }),
      ]),
    )
    await openPage()
    expect(calls()[0]).toMatchObject({ params: { path: { org_id: 'org-1' } } })
    expect(lastParams().query).toEqual({ limit: 20 })
    const row = wrapper.get('tbody tr')
    expect(row.get('a').attributes('href')).toBe('/alert-rules/r1')
    expect(row.get('a').text()).toBe('<b>Bold</b>')
    expect(row.text()).toContain('Activating')
    expect(row.text()).toContain('Severity is high or In CISA KEV is yes')
    expect(row.findAll('td')[3]!.text()).toBe('2')
  })

  it.each([
    ['viewer', false],
    ['member', true],
    ['admin', true],
    ['owner', true],
  ])('offers a new rule to a %s: %s', async (role, offered) => {
    mockGET.mockResolvedValue(page([]))
    await openPage('/alert-rules', role)
    expect(wrapper.text()).toContain('No alert rules yet')
    expect(wrapper.findAll('a[href="/alert-rules/new"]').length > 0).toBe(offered)
    expect(wrapper.text().includes('A member of this organization can create one')).toBe(!offered)
  })

  it('shows a failure and loads again on request', async () => {
    mockGET.mockRejectedValueOnce(new Error('Network error'))
    await openPage()
    expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load')
    await press('retry')
    expect(wrapper.text()).toContain('Critical CVEs')
  })

  it('says that the organization is suspended', async () => {
    mockGET.mockResolvedValue(problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'))
    await openPage()
    expect(wrapper.text()).toContain('Organization suspended')
    expect(wrapper.text()).toContain('organization is suspended')
    expect(wrapper.find('a[href="/alert-rules/new"]').exists()).toBe(false)
  })

  it('shows a refusal', async () => {
    mockGET.mockResolvedValue(problem(403, undefined, 'forbidden'))
    await openPage()
    expect(wrapper.text()).toContain('You do not have access to this page')
  })

  describe('filter', () => {
    it('is read from the URL', async () => {
      await openPage('/alert-rules?status=draft')
      expect(lastParams().query).toEqual({ limit: 20, status: 'draft' })
      expect(get('status-filter').element.value).toBe('draft')
    })

    it.each(['?status=bogus', '?status=', '?status=draft&status=error'])('ignores %s', async (search) => {
      await openPage(`/alert-rules${search}`)
      expect(lastParams().query).toEqual({ limit: 20 })
      expect(get('status-filter').element.value).toBe('')
    })

    it('goes to the URL, starts at the first page, and follows back', async () => {
      mockGET.mockResolvedValue(page(undefined, 'c1'))
      await openPage()
      await press('next-page')
      expect(lastParams().query).toEqual({ limit: 20, cursor: 'c1' })

      await get('status-filter').setValue('error')
      await flushPromises()
      expect(router.currentRoute.value.fullPath).toBe('/alert-rules?status=error')
      expect(lastParams().query).toEqual({ limit: 20, status: 'error' })
      expect(get('prev-page').attributes('disabled')).toBeDefined()

      router.back()
      await flushPromises()
      await vi.waitFor(() => expect(get('status-filter').element.value).toBe(''))
      await flushPromises()
      expect(lastParams().query).toEqual({ limit: 20 })
      expect(mockGET).toHaveBeenCalledTimes(4)
    })

    it('that finds nothing says so, and can be cleared', async () => {
      mockGET.mockResolvedValue(page([]))
      await openPage('/alert-rules?status=disabled')
      expect(wrapper.text()).toContain('No rules with the status Disabled')
      expect(wrapper.text()).not.toContain('No alert rules yet')
      mockGET.mockResolvedValue(page())
      get('clear-filter').element.focus()
      await press('clear-filter')
      expect(router.currentRoute.value.fullPath).toBe('/alert-rules')
      expect(wrapper.text()).toContain('Critical CVEs')
      expect(document.activeElement).toBe(get('status-filter').element)
    })

    it('sends no request when the page is left', async () => {
      await openPage('/alert-rules?status=draft')
      mockGET.mockClear()
      await router.push('/alert-rules/new')
      await flushPromises()
      expect(mockGET.mock.calls.filter((c) => c[0] === '/orgs/{org_id}/alert-rules')).toEqual([])
    })
  })

  describe('pages', () => {
    it('go forward with the cursor and back with the earlier one', async () => {
      mockGET.mockResolvedValueOnce(page(undefined, 'c1')).mockResolvedValueOnce(page(undefined, 'c2'))
      await openPage()
      await press('next-page')
      await press('next-page')
      expect(lastParams().query).toEqual({ limit: 20, cursor: 'c2' })
      expect(get('next-page').attributes('disabled')).toBeDefined()
      await press('prev-page')
      expect(lastParams().query).toEqual({ limit: 20, cursor: 'c1' })
      await press('prev-page')
      expect(lastParams().query).toEqual({ limit: 20 })
    })

    it('can be gone back from when the last rule on one was deleted', async () => {
      mockGET.mockResolvedValueOnce(page(undefined, 'c1')).mockResolvedValueOnce(page([]))
      await openPage()
      await press('next-page')
      expect(wrapper.text()).toContain('No more rules')
      expect(get('prev-page').attributes('disabled')).toBeUndefined()
    })

    it('are not offered for an empty list', async () => {
      mockGET.mockResolvedValue(page([]))
      await openPage()
      expect(has('next-page')).toBe(false)
    })
  })

  it('loads the first page of the other organization after a switch', async () => {
    mockGET.mockResolvedValue(page(undefined, 'c1'))
    await openPage('/alert-rules?status=active')
    await press('next-page')
    mockGET.mockResolvedValue(page([makeAlertRule({ name: 'Other rule' })]))
    useAuthStore().setActiveOrg('org-2')
    await flushPromises()
    expect(lastParams()).toEqual({ path: { org_id: 'org-2' }, query: { limit: 20, status: 'active' } })
    expect(wrapper.text()).toContain('Other rule')
    expect(wrapper.text()).not.toContain('Critical CVEs')
  })
})
