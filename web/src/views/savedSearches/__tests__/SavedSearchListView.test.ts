// ABOUTME: Tests the saved search list inside a real router: its states, visibility filter and roles.
// ABOUTME: The filter lives in the URL, so back and forward in the browser follow it.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import { makeOrg, makeSavedSearch, makeUser, ok, problem } from '@/__tests__/fixtures'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { GET: (...args: unknown[]) => mockGET(...args) } }))

// Imported here so that loading it does not count against the first test's time.
import '@/views/savedSearches/SavedSearchListView.vue'
import { routes } from '@/router'

let wrapper: VueWrapper
let router: Router

async function openPage(path = '/saved-searches', role = 'member', stubs: Record<string, boolean> = {}) {
  const auth = useAuthStore()
  auth.user = makeUser({ orgs: [makeOrg({ role }), makeOrg({ org_id: 'org-2', name: 'Other', role })] })
  auth.setActiveOrg('org-1')
  router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(path)
  wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [router], stubs } })
  await flushPromises()
}

const page = (items = [makeSavedSearch()]) => ok({ items })
const lastParams = () => (mockGET.mock.calls.at(-1)![1] as any).params
const get = (testid: string) => wrapper.get<HTMLSelectElement>(`[data-testid="${testid}"]`)
async function press(testid: string) {
  await get(testid).trigger('click')
  await flushPromises()
}

describe('SavedSearchListView', () => {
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
    expect(wrapper.get('h1').text()).toBe('Saved Searches')
    expect(wrapper.text()).toContain('Loading saved searches...')
  })

  it('shows each search, and which are the caller’s', async () => {
    mockGET.mockResolvedValue(
      page([
        makeSavedSearch({ id: 's1', name: '<b>Bold</b>', is_shared: false, is_creator: true }),
        makeSavedSearch({ id: 's2', name: 'Mine, shared', is_shared: true, is_creator: true }),
        makeSavedSearch({ id: 's3', name: 'Theirs', is_shared: true, is_creator: false }),
      ]),
    )
    await openPage()
    expect(mockGET).toHaveBeenCalledTimes(1)
    expect(mockGET.mock.calls[0]![0]).toBe('/orgs/{org_id}/saved-searches')
    expect(lastParams()).toEqual({ path: { org_id: 'org-1' }, query: { visibility: undefined } })
    const rows = wrapper.findAll('tbody tr')
    expect(rows.map((row) => row.get('a').attributes('href'))).toEqual([
      '/saved-searches/s1',
      '/saved-searches/s2',
      '/saved-searches/s3',
    ])
    expect(rows[0]!.get('a').text()).toBe('<b>Bold</b>')
    expect(rows.map((row) => row.findAll('td')[1]!.text())).toEqual(['Private', 'Shared', 'Shared'])
    expect(rows.map((row) => row.text().includes('Yours'))).toEqual([true, true, false])
    expect(rows[0]!.text()).toContain('Jan 15, 2025')
  })

  it.each([
    ['viewer', false],
    ['member', true],
    ['admin', true],
    ['owner', true],
  ])('offers a new search to a %s: %s', async (role, offered) => {
    mockGET.mockResolvedValue(page([]))
    await openPage('/saved-searches', role)
    expect(wrapper.text()).toContain('No saved searches yet')
    expect(wrapper.findAll('a[href="/saved-searches/new"]').length > 0).toBe(offered)
    expect(wrapper.text().includes('A member of this organization can create one')).toBe(!offered)
  })

  it('shows a failure and loads again on request', async () => {
    mockGET.mockRejectedValueOnce(new Error('Network error'))
    await openPage()
    expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load')
    await press('retry')
    expect(wrapper.text()).toContain('KEV this quarter')
  })

  it('says that the organization is suspended', async () => {
    mockGET.mockResolvedValue(problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'))
    await openPage()
    expect(wrapper.text()).toContain('Organization suspended')
  })

  it('shows a refusal', async () => {
    mockGET.mockResolvedValue(problem(403, undefined, 'forbidden'))
    await openPage()
    expect(wrapper.text()).toContain('You do not have access to this page')
  })

  // The API gives at most 200 and says nothing about the rest. The line is below the table, whose
  // rows are left out: that many take seconds to render on a busy machine.
  it.each([
    [199, false],
    [200, true],
  ])('of %i searches says that older ones may be missing: %s', async (count, said) => {
    mockGET.mockResolvedValue(
      page(Array.from({ length: count }, (_, i) => makeSavedSearch({ id: `s${i}` }))),
    )
    await openPage('/saved-searches', 'member', { TableBody: true })
    expect(wrapper.text().includes('Only the 200 most recently updated searches are shown')).toBe(said)
  })

  describe('filter', () => {
    it.each(['private', 'shared'])('is read from the URL: %s', async (visibility) => {
      await openPage(`/saved-searches?visibility=${visibility}`)
      expect(lastParams().query).toEqual({ visibility })
      expect(get('visibility-filter').element.value).toBe(visibility)
    })

    it.each(['?visibility=bogus', '?visibility=', '?visibility=private&visibility=shared'])(
      'ignores %s',
      async (search) => {
        await openPage(`/saved-searches${search}`)
        expect(lastParams().query).toEqual({ visibility: undefined })
        expect(get('visibility-filter').element.value).toBe('')
      },
    )

    it('goes to the URL and follows back', async () => {
      await openPage()
      await get('visibility-filter').setValue('shared')
      await flushPromises()
      expect(router.currentRoute.value.fullPath).toBe('/saved-searches?visibility=shared')
      expect(lastParams().query).toEqual({ visibility: 'shared' })

      router.back()
      await vi.waitFor(() => expect(get('visibility-filter').element.value).toBe(''))
      await flushPromises()
      expect(lastParams().query).toEqual({ visibility: undefined })
      expect(mockGET).toHaveBeenCalledTimes(3)
    })

    it.each([
      ['private', 'You have no private searches'],
      ['shared', 'No shared searches'],
    ])('that finds nothing says so, and can be cleared: %s', async (visibility, title) => {
      mockGET.mockResolvedValue(page([]))
      await openPage(`/saved-searches?visibility=${visibility}`)
      expect(wrapper.text()).toContain(title)
      expect(wrapper.text()).not.toContain('No saved searches yet')
      mockGET.mockResolvedValue(page())
      get('clear-filter').element.focus()
      await press('clear-filter')
      expect(router.currentRoute.value.fullPath).toBe('/saved-searches')
      expect(wrapper.text()).toContain('KEV this quarter')
      expect(document.activeElement).toBe(get('visibility-filter').element)
    })
  })

  it('loads the list of the other organization after a switch', async () => {
    await openPage('/saved-searches?visibility=shared')
    mockGET.mockResolvedValue(page([makeSavedSearch({ name: 'Other search' })]))
    useAuthStore().setActiveOrg('org-2')
    await flushPromises()
    expect(lastParams()).toEqual({ path: { org_id: 'org-2' }, query: { visibility: 'shared' } })
    expect(wrapper.text()).toContain('Other search')
    expect(wrapper.text()).not.toContain('KEV this quarter')
  })
})
