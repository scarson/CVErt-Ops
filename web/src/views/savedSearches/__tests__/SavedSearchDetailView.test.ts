// ABOUTME: Tests the saved search page inside a real router: its states, results, pages and controls by role.
// ABOUTME: A search that cannot be run must stay on screen, and nothing is run that the caller cannot see.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { makeCVEItem, makeSavedSearch, ok, problem } from '@/__tests__/fixtures'
import { bodyText, cleanupPortals, clickTestId, findTestId, loseFocus } from '@/__tests__/dom'
import { mountAt, signIn } from '@/__tests__/page'

const api = vi.hoisted(() => {
  const method = () => vi.fn<(...args: any[]) => any>()
  return { GET: method(), POST: method(), DELETE: method() }
})
vi.mock('@/lib/api/client', () => ({ default: api }))

// Imported here so that loading it does not count against the first test's time.
import '@/views/savedSearches/SavedSearchDetailView.vue'
import '@/views/savedSearches/SavedSearchListView.vue'

const LIST = '/orgs/{org_id}/saved-searches'
const SEARCH = `${LIST}/{id}`
const EXECUTE = `${SEARCH}/execute`
let answers: Record<string, unknown>
let wrapper: VueWrapper
let router: Router

async function openPage(role = 'member') {
  signIn(role)
  ;({ wrapper, router } = await mountAt('/saved-searches/search-001'))
}

const setSearch = (overrides: Parameters<typeof makeSavedSearch>[0]) =>
  (answers[SEARCH] = ok(makeSavedSearch(overrides)))
const results = (ids: string[], next_cursor?: string) =>
  ok({ items: ids.map((cve_id) => makeCVEItem({ cve_id })), next_cursor })
const invalidQuery = () => problem(422, undefined, 'saved search has invalid query')

const runs = () => api.POST.mock.calls.filter((c) => c[0] === EXECUTE).map((c) => c[1].params)
const lastQuery = () => runs().at(-1)!.query
const get = (testid: string) => wrapper.get<HTMLButtonElement>(`[data-testid="${testid}"]`)
const has = (testid: string) => wrapper.find(`[data-testid="${testid}"]`).exists()
const path = () => router.currentRoute.value.fullPath
async function press(testid: string) {
  await clickTestId(testid)
  await flushPromises()
}

describe('SavedSearchDetailView', () => {
  beforeEach(() => {
    for (const method of Object.values(api)) method.mockReset()
    answers = { [LIST]: ok({ items: [] }), [SEARCH]: ok(makeSavedSearch()) }
    api.GET.mockImplementation((p) => Promise.resolve(answers[p]))
    api.POST.mockResolvedValue(results(['CVE-2024-0001']))
  })
  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe('states', () => {
    it('says that it is loading, under a heading, and runs nothing yet', async () => {
      api.GET.mockReturnValue(new Promise(() => {}))
      await openPage()
      expect(wrapper.get('h1').text()).toBe('Saved Search')
      expect(wrapper.text()).toContain('Loading the saved search...')
      expect(has('delete-search')).toBe(false)
      expect(runs()).toEqual([])
    })

    it('shows the query in words', async () => {
      setSearch({
        name: '<i>x</i>',
        is_shared: true,
        query_json: {
          logic: 'or',
          conditions: [
            { field: 'severity', operator: 'eq', value: 'high' },
            { field: 'vendor', operator: 'eq', value: '<img src=x>' },
          ],
        },
      })
      await openPage()
      expect(wrapper.get('h1').text()).toBe('<i>x</i>')
      expect(get('search-query').findAll('li').map((li) => li.text())).toEqual([
        'Severity is high',
        '{"field":"vendor","operator":"eq","value":"<img src=x>"}',
      ])
      expect(get('search-query').text()).toContain('any of these is true')
      expect(wrapper.find('img').exists()).toBe(false)
    })

    it.each([
      [false, true, 'Private. Only you can see it.'],
      [true, true, 'Shared by you with everyone in the organization.'],
      [true, false, 'Shared with everyone in the organization.'],
    ])('says who can see it (shared: %s, creator: %s)', async (is_shared, is_creator, text) => {
      setSearch({ is_shared, is_creator })
      await openPage()
      expect(wrapper.text()).toContain(text)
    })

    it.each([
      ['not found', () => problem(404, undefined, 'not found'), 'Not found'],
      ['suspended', () => problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'), 'Organization suspended'],
      ['refused', () => problem(403, undefined, 'forbidden'), 'You do not have access to this page'],
    ])('%s: says so, without controls, and runs nothing', async (_state, answer, text) => {
      answers[SEARCH] = answer()
      await openPage('owner')
      expect(wrapper.text()).toContain(text)
      expect(has('edit-search') || has('delete-search')).toBe(false)
      expect(runs()).toEqual([])
    })

    it('not found: says that the search may be private to another member', async () => {
      answers[SEARCH] = problem(404, undefined, 'not found')
      await openPage()
      expect(wrapper.text()).toContain('It was deleted, is private to the person who made it, or belongs to another organization.')
    })

    it('shows a failure and loads again on request', async () => {
      api.GET.mockRejectedValueOnce(new Error('Network error'))
      await openPage()
      expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load the saved search')
      await press('retry')
      expect(wrapper.get('h1').text()).toBe('KEV this quarter')
      expect(runs()).toHaveLength(1)
    })

    it('loads and runs the other search when the address changes, from its first page', async () => {
      api.POST.mockResolvedValue(results(['CVE-2024-0001'], 'c1'))
      await openPage()
      await press('next-page')
      setSearch({ id: 'search-002', name: 'Second' })
      await router.push('/saved-searches/search-002')
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('Second')
      expect(runs().at(-1)).toEqual({
        path: { org_id: 'org-1', id: 'search-002' },
        query: { cursor: undefined, limit: 25 },
      })
      expect(runs()).toHaveLength(3)
    })

    it('goes to the list when another organization is chosen, and does not ask it for this search', async () => {
      await openPage()
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await vi.waitFor(() => expect(path()).toBe('/saved-searches'))
      expect(runs()).toHaveLength(1)
      expect(api.GET.mock.calls.filter((c) => c[0] === SEARCH)).toHaveLength(1)
    })
  })

  describe('results', () => {
    it('are asked for once and shown', async () => {
      await openPage('viewer')
      expect(runs()).toEqual([
        { path: { org_id: 'org-1', id: 'search-001' }, query: { cursor: undefined, limit: 25 } },
      ])
      expect(wrapper.get('a[href="/cves/CVE-2024-0001"]').text()).toBe('CVE-2024-0001')
    })

    it('are announced as loading while the search is already on screen', async () => {
      api.POST.mockReturnValue(new Promise(() => {}))
      await openPage()
      expect(wrapper.text()).toContain('Running the search...')
      expect(get('search-query').text()).toContain('In CISA KEV is yes')
    })

    it('are paged with the cursor, and back with the earlier one', async () => {
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1'))
        .mockResolvedValueOnce(results(['CVE-2024-0002'], 'c2'))
        .mockResolvedValueOnce(results(['CVE-2024-0003']))
      await openPage()
      expect(get('prev-page').element.disabled).toBe(true)
      await press('next-page')
      expect(lastQuery()).toEqual({ cursor: 'c1', limit: 25 })
      expect(wrapper.text()).toContain('CVE-2024-0002')
      expect(wrapper.text()).not.toContain('CVE-2024-0001')
      await press('next-page')
      expect(lastQuery()).toEqual({ cursor: 'c2', limit: 25 })
      expect(get('next-page').element.disabled).toBe(true)
      await press('prev-page')
      expect(lastQuery()).toEqual({ cursor: 'c1', limit: 25 })
      await press('prev-page')
      expect(lastQuery()).toEqual({ cursor: undefined, limit: 25 })
      // Turning a page asks for the page, and once for the search it was found by.
      expect(api.GET.mock.calls.map((c) => c[0])).toEqual(Array(5).fill(SEARCH))
    })

    it('bring the conditions they were found by, when another user changed those before the next page', async () => {
      api.POST.mockResolvedValue(results(['CVE-2024-0001'], 'c1'))
      await openPage()
      expect(get('search-query').text()).not.toContain('Severity')
      api.POST.mockImplementation(() => {
        // Changed while the page is on its way, so only a load after it can tell.
        setSearch({ query_json: { logic: 'and', conditions: [{ field: 'severity', operator: 'eq', value: 'low' }] } })
        return Promise.resolve(results(['CVE-2024-0002']))
      })
      await press('next-page')
      expect(get('search-query').text()).toContain('Severity is low')
      expect(wrapper.text()).toContain('CVE-2024-0002')
      expect(runs()).toHaveLength(2)
    })

    it('of another page stay when the search cannot be loaded again', async () => {
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1')).mockResolvedValue(results(['CVE-2024-0002']))
      await openPage()
      answers[SEARCH] = problem(500, undefined, 'internal error')
      await press('next-page')
      expect(wrapper.text()).toContain('CVE-2024-0002')
      expect(has('search-query')).toBe(true)
      expect(has('retry')).toBe(false)
    })

    it('are asked for once however often a button is pressed, and focus stays on it', async () => {
      let answer!: (result: unknown) => void
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1'))
        .mockResolvedValueOnce(results(['CVE-2024-0002'], 'c2'))
        .mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)))
      await openPage()
      await press('next-page')
      get('next-page').element.focus()
      await press('next-page')
      expect(get('prev-page').element.disabled).toBe(true)
      expect(get('next-page').element.disabled).toBe(true)
      loseFocus()
      await press('prev-page')
      expect(runs()).toHaveLength(3)
      answer(results(['CVE-2024-0003'], 'c3'))
      await flushPromises()
      expect(wrapper.text()).toContain('CVE-2024-0003')
      expect(document.activeElement).toBe(get('next-page').element)
    })

    it('that are none say so, without pages', async () => {
      api.POST.mockResolvedValue(results([]))
      await openPage()
      expect(get('no-results').text()).toBe('No CVE matches this search.')
      expect(has('next-page')).toBe(false)
    })

    // The server applies a regular expression to each page after reading it, so a page can be
    // empty while later ones are not.
    it('that are none on one page lead on to the next', async () => {
      api.POST.mockResolvedValueOnce(results([], 'c1')).mockResolvedValueOnce(results(['CVE-2024-0002']))
      await openPage()
      expect(get('no-results').text()).toBe('No CVE on this page matches. There are more pages to look through.')
      await press('next-page')
      expect(lastQuery()).toEqual({ cursor: 'c1', limit: 25 })
      expect(wrapper.text()).toContain('CVE-2024-0002')
    })

    it('that end on an empty page can be gone back from', async () => {
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1')).mockResolvedValueOnce(results([]))
      await openPage()
      await press('next-page')
      expect(get('no-results').text()).toBe('No more CVEs match.')
      expect(get('prev-page').element.disabled).toBe(false)
      expect(get('next-page').element.disabled).toBe(true)
    })

    it.each([
      ['by the network', () => Promise.reject(new Error('Network error')), 'Failed to run the search. Please try again.'],
      ['by the server', () => Promise.resolve(problem(500, undefined, 'internal error')), 'Failed to run the search. Please try again.'],
      ['by the time limit', () => Promise.resolve(problem(503, 'urn:cvert:error:search_time_limit', 'the search exceeded its time limit; narrow its conditions')), 'the search exceeded its time limit; narrow its conditions'],
      ['by the request limit', () => Promise.resolve(problem(429, PROBLEM_RATE_LIMITED, 'rate limit exceeded')), 'rate limit exceeded'],
    ])('refused %s keep the search on screen, and the same page is asked for again', async (_by, answer, text) => {
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1')).mockImplementationOnce(answer)
      await openPage()
      await press('next-page')
      expect(wrapper.get('[role="alert"]').text()).toBe(text)
      expect(get('search-query').text()).toContain('In CISA KEV is yes')
      expect(has('delete-search')).toBe(true)
      expect(runs()).toHaveLength(2)
      await press('retry')
      expect(lastQuery()).toEqual({ cursor: 'c1', limit: 25 })
      expect(wrapper.text()).toContain('CVE-2024-0001')
    })

    // Its owner can stop sharing a search, or delete it, while another member has it open.
    it.each([
      ['is gone or private now', () => problem(404, undefined, 'not found'), 'Not found'],
      ['is closed to the caller', () => problem(403, undefined, 'forbidden'), 'You do not have access to this page'],
      ['is of a suspended organization', () => problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'), 'Organization suspended'],
    ])('of a search that %s take the search off the page', async (_what, answer, title) => {
      setSearch({ name: 'Their search', is_shared: true, is_creator: false })
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1')).mockResolvedValueOnce(answer())
      await openPage('admin')
      get('next-page').element.focus()
      await press('next-page')
      expect(wrapper.findAll('h2').map((h) => h.text())).toEqual([title])
      expect(wrapper.text()).not.toContain('Their search')
      expect(wrapper.text()).not.toContain('In CISA KEV')
      expect(has('edit-search') || has('delete-search') || has('next-page')).toBe(false)
      expect(document.activeElement).toBe(wrapper.get('h1').element)
      expect(runs()).toHaveLength(2)
    })

    it('that cannot be run any more on the next page leave focus at the reason', async () => {
      api.POST.mockResolvedValueOnce(results(['CVE-2024-0001'], 'c1')).mockResolvedValueOnce(invalidQuery())
      await openPage()
      get('next-page').element.focus()
      await press('next-page')
      expect(document.activeElement).toBe(get('invalid-query').element)
    })

    it('of a query that is not valid are not offered again, and Edit is', async () => {
      api.POST.mockResolvedValue(invalidQuery())
      await openPage()
      const notice = get('invalid-query')
      expect(notice.text()).toContain('This search cannot be run, because its query is not valid.')
      expect(notice.get('a').attributes('href')).toBe('/saved-searches/search-001/edit')
      expect(has('retry')).toBe(false)
      expect(has('next-page')).toBe(false)
      expect(get('search-query').text()).toContain('In CISA KEV is yes')
    })

    it('of a query that is not valid say what is wrong with it', async () => {
      const errors = [{ location: 'query_json.conditions[0].severity', message: 'value must list at least one item' }]
      api.POST.mockResolvedValue(problem(422, undefined, 'saved search has invalid query', { errors }))
      await openPage()
      expect(get('invalid-query').text().replace(/\s+/g, ' ')).toBe(
        'This search cannot be run, because its query is not valid. ' +
          'Condition 1: value must list at least one item. Edit the search',
      )
    })

    it('of a query that is not valid do not offer Edit to those who may not', async () => {
      setSearch({ is_shared: true, is_creator: false })
      api.POST.mockResolvedValue(invalidQuery())
      await openPage('member')
      expect(get('invalid-query').find('a').exists()).toBe(false)
      expect(get('invalid-query').text()).toContain('The person who made it, or an admin, can correct it.')
    })
  })

  describe('controls', () => {
    it.each([
      ['viewer', true, true, false],
      ['member', true, false, true],
      ['member', true, true, true],
      ['member', false, true, false],
      ['admin', false, true, true],
      ['owner', false, true, true],
    ])('for a %s (creator: %s, shared: %s): %s', async (role, is_creator, is_shared, offered) => {
      setSearch({ is_creator, is_shared })
      await openPage(role)
      expect(has('edit-search')).toBe(offered)
      expect(has('delete-search')).toBe(offered)
    })

    it('Edit goes to the form', async () => {
      await openPage()
      expect(get('edit-search').attributes('href')).toBe('/saved-searches/search-001/edit')
    })
  })

  describe('delete', () => {
    it.each([
      [true, true, 'Everyone in the organization loses it. This cannot be undone.'],
      [true, false, 'Another member made it. Everyone in the organization loses it. This cannot be undone.'],
      [false, true, 'This cannot be undone.'],
    ])('of a search that is shared (%s), by the caller (%s), states what is lost', async (is_shared, is_creator, text) => {
      setSearch({ is_shared, is_creator })
      await openPage('admin')
      await press('delete-search')
      expect(document.querySelector('[role="alertdialog"] p')!.textContent).toBe(text)
      expect(findTestId('confirm-phrase')).toBeNull()
      expect(api.DELETE).not.toHaveBeenCalled()
    })

    it.each([
      ['204', { data: undefined, error: undefined, response: { ok: true, status: 204 } }],
      ['404, as it is gone already', problem(404, undefined, 'not found')],
    ])('goes to the list after a %s', async (_answer, answer) => {
      api.DELETE.mockResolvedValue(answer)
      await openPage()
      await press('delete-search')
      await press('confirm-action')
      expect(api.DELETE.mock.calls).toEqual([
        [SEARCH, { params: { path: { org_id: 'org-1', id: 'search-001' } } }],
      ])
      await vi.waitFor(() => expect(path()).toBe('/saved-searches'))
    })

    it.each([
      ['a refusal', () => Promise.resolve(problem(403, undefined, 'forbidden')), 'You can no longer change or delete this search. It may not be shared any more, or your role may have changed.'],
      ['a server error', () => Promise.resolve(problem(500, undefined, 'internal error')), 'Could not delete the search. Please try again.'],
      ['a network failure', () => Promise.reject(new Error('Network error')), 'Could not delete the search. Please try again.'],
    ])('keeps the dialog open after %s', async (_what, answer, text) => {
      api.DELETE.mockImplementation(answer)
      await openPage()
      await press('delete-search')
      await press('confirm-action')
      expect(findTestId('confirm-error')!.textContent).toContain(text)
      expect(path()).toBe('/saved-searches/search-001')
      expect(bodyText()).toContain('KEV this quarter')
    })

    it('does not lead to the list when the page was left during the request', async () => {
      await openPage()
      await press('delete-search')
      let answer!: (result: unknown) => void
      api.DELETE.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      await press('confirm-action')
      await router.push('/saved-searches/search-001/edit')
      await flushPromises()
      answer({ data: undefined, error: undefined, response: { ok: true, status: 204 } })
      await flushPromises()
      expect(path()).toBe('/saved-searches/search-001/edit')
    })

    it('is not asked about the search that the browser goes back to', async () => {
      await openPage()
      await press('delete-search')
      setSearch({ id: 'search-002', name: 'Second' })
      await router.push('/saved-searches/search-002')
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('Second')
      expect(findTestId('confirm-action')).toBeNull()
    })

    it('that is refused because the search is private again takes it off the page', async () => {
      setSearch({ name: 'Their search', is_shared: true, is_creator: false })
      await openPage('admin')
      await press('delete-search')
      api.DELETE.mockResolvedValue(problem(403, undefined, 'forbidden'))
      answers[SEARCH] = problem(404, undefined, 'not found')
      await press('confirm-action')
      expect(findTestId('confirm-action')).toBeNull()
      expect(bodyText()).toContain('Not found')
      expect(bodyText()).not.toContain('Their search')
      expect(path()).toBe('/saved-searches/search-001')
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })
  })
})
