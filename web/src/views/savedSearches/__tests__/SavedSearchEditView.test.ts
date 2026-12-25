// ABOUTME: Tests the page that creates and edits a saved search, inside a real router with the real editor.
// ABOUTME: Asserts the exact bodies sent, and that no failure loses anything that was typed.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { makeSavedSearch, ok, problem } from '@/__tests__/fixtures'
import { loseFocus } from '@/__tests__/dom'
import { leaveForm, mountAt, signIn } from '@/__tests__/page'

const api = vi.hoisted(() => {
  const method = () => vi.fn<(...args: any[]) => any>()
  return { GET: method(), POST: method(), PATCH: method() }
})
vi.mock('@/lib/api/client', () => ({ default: api }))

// Imported here so that loading them does not count against the first test's time.
import '@/views/savedSearches/SavedSearchEditView.vue'
import '@/views/savedSearches/SavedSearchDetailView.vue'
import '@/views/savedSearches/SavedSearchListView.vue'

const LIST = '/orgs/{org_id}/saved-searches'
const SEARCH = `${LIST}/{id}`
const VALIDATE = '/orgs/{org_id}/alert-rules/validate'
const HIGH = { field: 'severity', operator: 'eq', value: 'high' }
const VENDOR = { field: 'vendor', operator: 'eq', value: 'x' }
const all = (...conditions: unknown[]) => ({ logic: 'and', conditions })

let answers: Record<string, unknown>
let posts: Record<string, unknown>
let wrapper: VueWrapper
let router: Router

async function openPage(path: string, role = 'member', suspended = false) {
  signIn(role, { suspended })
  ;({ wrapper, router } = await mountAt(path))
}
const NEW = '/saved-searches/new'
const EDIT = '/saved-searches/search-001/edit'
async function openEdit(search: Parameters<typeof makeSavedSearch>[0] = {}, role?: string) {
  answers[SEARCH] = ok(makeSavedSearch({ query_json: all(HIGH), ...search }))
  await openPage(EDIT, role)
}

const get = (testid: string) => wrapper.get<HTMLInputElement>(`[data-testid="${testid}"]`)
const has = (testid: string) => wrapper.find(`[data-testid="${testid}"]`).exists()
const path = () => router.currentRoute.value.fullPath
const sent = (method: 'POST' | 'PATCH', to: string) =>
  api[method].mock.calls.filter((c) => c[0] === to).map((c) => c[1].body)
const saves = () => [...sent('POST', LIST), ...sent('PATCH', SEARCH)]

async function submit() {
  await get('search-form').trigger('submit')
  await flushPromises()
}
async function press(testid: string) {
  await get(testid).trigger('click')
  await flushPromises()
}
// Past the pause after which the editor checks the query with the server.
const checked = () => new Promise((resolve) => setTimeout(resolve, 550)).then(flushPromises)
const verdict = (errors: { index: number; message: string }[] = []) =>
  ok({ valid: errors.length === 0, errors, warnings: [], is_epss_only: false, has_epss_condition: false })

describe('SavedSearchEditView', () => {
  beforeEach(() => {
    for (const method of Object.values(api)) method.mockReset()
    answers = { [LIST]: ok({ items: [] }), [SEARCH]: ok(makeSavedSearch()) }
    posts = { [VALIDATE]: verdict(), [`${SEARCH}/execute`]: ok({ items: [] }) }
    api.GET.mockImplementation((p) => Promise.resolve(answers[p]))
    api.POST.mockImplementation((p) => Promise.resolve(posts[p]))
  })
  afterEach(() => wrapper.unmount())

  describe('states', () => {
    it.each([NEW, EDIT])('%s is refused to a viewer without a request', async (to) => {
      await openPage(to, 'viewer')
      expect(wrapper.text()).toContain('You do not have access to this page')
      expect(wrapper.text()).toContain('member')
      expect(has('search-form')).toBe(false)
      expect(api.GET).not.toHaveBeenCalled()
      expect(api.POST).not.toHaveBeenCalled()
    })

    it.each([
      [NEW, 'New Saved Search'],
      [EDIT, 'Edit Saved Search'],
    ])('%s says that the organization is suspended', async (to, heading) => {
      answers[SEARCH] = problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended')
      await openPage(to, 'member', true)
      expect(wrapper.get('h1').text()).toBe(heading)
      expect(wrapper.text()).toContain('Organization suspended')
      expect(has('search-form')).toBe(false)
    })

    it.each([
      ['member', { is_creator: true, is_shared: false }],
      ['admin', { is_creator: false, is_shared: true }],
    ])('for a %s and a search with %o has the form', async (role, search) => {
      await openEdit(search, role)
      expect(has('search-form')).toBe(true)
      expect(wrapper.text()).not.toContain('You do not have access to this page')
    })

    it('is refused to a member for a search that another shared', async () => {
      await openEdit({ is_creator: false, is_shared: true })
      expect(has('search-form')).toBe(false)
      expect(wrapper.text()).toContain('You do not have access to this page')
      expect(wrapper.text()).toContain('Only the person who made this search, or an admin, can change it.')
      expect(wrapper.get('a[href="/saved-searches/search-001"]').text()).toBe('Back to the search')
    })

    it('says that it is loading', async () => {
      api.GET.mockReturnValue(new Promise(() => {}))
      await openPage(EDIT)
      expect(wrapper.text()).toContain('Loading the saved search...')
      expect(has('search-form')).toBe(false)
    })

    it('says that the search was not found', async () => {
      answers[SEARCH] = problem(404, undefined, 'not found')
      await openPage(EDIT)
      expect(wrapper.text()).toContain('Not found')
      expect(wrapper.text()).toContain('It was deleted, is private to the person who made it, or belongs to another organization.')
      expect(wrapper.get('a[href="/saved-searches"]').text()).toBe('Back to saved searches')
    })

    it('shows a failure and loads again on request', async () => {
      api.GET.mockRejectedValueOnce(new Error('Network error'))
      await openPage(EDIT)
      expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load')
      await press('retry')
      expect(get('search-name').element.value).toBe('KEV this quarter')
    })

    it.each([NEW, EDIT])('%s goes to the list when another organization is chosen', async (to) => {
      await openPage(to)
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await vi.waitFor(() => expect(path()).toBe('/saved-searches'))
    })

    it('starts again when the address changes between searches, and to a new one', async () => {
      await openEdit({ name: 'First', is_shared: true })
      await get('search-name').setValue('Typed')
      answers[SEARCH] = ok(makeSavedSearch({ id: 'search-002', name: 'Second', query_json: all(VENDOR) }))
      await leaveForm(router, '/saved-searches/search-002/edit')
      expect(get('search-name').element.value).toBe('Second')
      expect(get('search-shared').element.checked).toBe(false)
      expect(has('query-json')).toBe(true)

      await router.push(NEW)
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('New Saved Search')
      expect(get('search-name').element.value).toBe('')
      expect(has('query-json')).toBe(false)
    })
  })

  describe('new', () => {
    async function fill() {
      await openPage(NEW)
      await get('search-name').setValue('My search')
      await get('condition-value').setValue('high')
    }
    const created = () => {
      const search = makeSavedSearch({ id: 'new-1', name: 'My search', query_json: all(HIGH) })
      answers[SEARCH] = ok(search)
      posts[LIST] = ok(search)
    }

    it.each([false, true])('saves with shared %s, then shows the search', async (is_shared) => {
      await fill()
      expect(get('search-shared').element.checked).toBe(false)
      await get('search-shared').setValue(is_shared)
      created()
      await submit()
      expect(saves()).toEqual([{ name: 'My search', query_json: all(HIGH), is_shared }])
      expect(api.POST.mock.calls.find((c) => c[0] === LIST)![1].params).toEqual({ path: { org_id: 'org-1' } })
      await vi.waitFor(() => expect(path()).toBe('/saved-searches/new-1'))
    })

    it('takes a name of at most 255 characters', async () => {
      await openPage(NEW)
      expect(get('search-name').attributes('maxlength')).toBe('255')
    })

    it('shows what is missing and sends nothing', async () => {
      await openPage(NEW)
      await get('search-name').setValue('  ')
      await submit()
      expect(saves()).toEqual([])
      expect(get('search-name').attributes('aria-invalid')).toBe('true')
      expect(get('search-name-error').text()).toBe('Enter a name.')
      expect(wrapper.text()).toContain('Choose a value.')
      expect(document.activeElement).toBe(get('search-name').element)

      await get('search-name').setValue(' ')
      expect(get('search-name-error').text()).toBe('Enter a name.')
      await get('search-name').setValue('My search')
      expect(has('search-name-error')).toBe(false)
      expect(wrapper.text()).toContain('Choose a value.')
      await submit()
      expect(document.activeElement).toBe(get('condition-value').element)
      expect(saves()).toEqual([])
    })

    it('checks the query without watchlists, and does not send one with errors', async () => {
      posts[VALIDATE] = verdict([{ index: 0, message: 'can never match' }])
      await fill()
      await checked()
      expect(sent('POST', VALIDATE)).toEqual([{ ...all(HIGH), watchlist_ids: [] }])
      await submit()
      expect(saves()).toEqual([])
      expect(get('condition-messages').text()).toBe('can never match')
      expect(document.activeElement).toBe(get('condition-value').element)
    })

    describe('refused', () => {
      function expectDraftKept() {
        expect(path()).toBe(NEW)
        expect(get('search-name').element.value).toBe('My search')
        expect(get('condition-value').element.value).toBe('high')
        expect(get('save').element.matches(':disabled')).toBe(false)
      }

      it.each([
        ['by a suspended organization', () => problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'), 'organization is suspended'],
        ['by the role', () => problem(403, undefined, 'member role required'), 'member role required'],
        ['by the server’s “forbidden”', () => problem(403, undefined, 'forbidden'), 'You cannot create searches in this organization. Your role may have changed.'],
        [
          'by a lost connection, after which the search may be there',
          () => problem(503, undefined, 'Could not reach the server. Check your connection and try again.'),
          'No answer came back, so the search may have been created all the same. Look for it in the list before you try again.',
        ],
        ['by a server error', () => problem(500, undefined, 'internal error'), 'Could not save the search. Please try again.'],
        ['by the request limit', () => problem(429, PROBLEM_RATE_LIMITED, 'rate limit exceeded'), 'rate limit exceeded'],
        [
          'for the query as a whole',
          () => problem(422, undefined, 'validation failed', { errors: [{ location: 'body.query_json', message: 'query_json validation failed' }] }),
          'query_json validation failed',
        ],
      ])('%s keeps the draft and says why', async (_why, answer, text) => {
        await fill()
        posts[LIST] = answer()
        await submit()
        expect(get('form-error').text()).toBe(text)
        expect(get('form-error').attributes('role')).toBe('alert')
        expectDraftKept()
      })

      it('by the network keeps the draft and says so', async () => {
        await fill()
        api.POST.mockRejectedValue(new Error('Network error'))
        await submit()
        expect(get('form-error').text()).toBe('Could not save the search. Please try again.')
        expectDraftKept()
      })

      it.each([
        ['in use', () => problem(409, undefined, 'another saved search by the same person has this name')],
        [
          'the server does not take',
          () => problem(422, undefined, 'validation failed', { errors: [{ location: 'body.name', message: 'another saved search by the same person has this name' }] }),
        ],
      ])('for a name %s shows it at the name', async (_why, answer) => {
        await fill()
        posts[LIST] = answer()
        await submit()
        expect(get('search-name-error').text()).toBe('another saved search by the same person has this name')
        expect(has('form-error')).toBe(false)
        expect(document.activeElement).toBe(get('search-name').element)
        expectDraftKept()

        await get('search-name').setValue('My search 2')
        expect(get('search-name-error').text()).toBe('another saved search by the same person has this name')
      })

      it('for a condition shows it at the condition, also a second time', async () => {
        await fill()
        posts[LIST] = problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.query_json.conditions[0].extra', message: 'unexpected property' }],
        })
        await submit()
        expect(get('condition-messages').text()).toBe('unexpected property')
        expect(document.activeElement).toBe(get('condition-value').element)
        expect(has('form-error')).toBe(false)
        expectDraftKept()

        await get('condition-value').setValue('low')
        await checked()
        expect(get('condition-messages').text()).toBe('')
        await submit()
        expect(get('condition-messages').text()).toBe('unexpected property')
      })
    })

    it('is saved once while a save is under way, and focus returns after a failure', async () => {
      await fill()
      let answer!: (result: unknown) => void
      api.POST.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      get('save').element.focus()
      await submit()
      expect(get('save').text()).toBe('Saving...')
      for (const control of ['search-name', 'search-shared', 'condition-value', 'save']) {
        expect(get(control).element.matches(':disabled')).toBe(true)
      }
      loseFocus()
      await submit()
      expect(sent('POST', LIST)).toHaveLength(1)
      answer(problem(403, undefined, 'forbidden'))
      await flushPromises()
      expect(document.activeElement).toBe(get('save').element)
    })

    it('is saved once when Save is pressed again before the page has changed', async () => {
      await fill()
      created()
      let proceed!: () => void
      router.beforeEach(() => new Promise<void>((resolve) => (proceed = resolve)))
      await submit()
      expect(get('save').element.matches(':disabled')).toBe(true)
      await submit()
      expect(sent('POST', LIST)).toHaveLength(1)
      proceed()
      await vi.waitFor(() => expect(path()).toBe('/saved-searches/new-1'))
    })

    it('does not go to the search when the page was left during the save', async () => {
      await fill()
      let answer!: (result: unknown) => void
      api.POST.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      await submit()
      await leaveForm(router, '/saved-searches')
      answer(ok(makeSavedSearch({ id: 'new-1' })))
      await flushPromises()
      expect(path()).toBe('/saved-searches')
    })
  })

  describe('edit', () => {
    beforeEach(() => {
      api.PATCH.mockImplementation((_p, { body }) => Promise.resolve(ok(makeSavedSearch(body))))
    })

    it('sends only a changed name', async () => {
      await openEdit()
      await get('search-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
      expect(api.PATCH.mock.calls[0]![1].params).toEqual({ path: { org_id: 'org-1', id: 'search-001' } })
      await vi.waitFor(() => expect(path()).toBe('/saved-searches/search-001'))
    })

    it('sends only a changed query, whole', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      await submit()
      expect(saves()).toEqual([{ query_json: all({ ...HIGH, value: 'low' }) }])
    })

    it('sends only a changed sharing', async () => {
      await openEdit()
      await get('search-shared').setValue(true)
      await submit()
      expect(saves()).toEqual([{ is_shared: true }])
    })

    it('goes back without a request when nothing has changed', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      await get('condition-value').setValue('high')
      await submit()
      expect(saves()).toEqual([])
      await vi.waitFor(() => expect(path()).toBe('/saved-searches/search-001'))
    })

    it('renames a search that the builder cannot show without touching its query', async () => {
      await openEdit({ query_json: all(VENDOR) })
      expect(JSON.parse(get('query-json').element.value)).toEqual(all(VENDOR))
      await get('search-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
    })

    it('renames a search whose stored query the server finds errors in', async () => {
      posts[VALIDATE] = verdict([{ index: 0, message: 'no longer allowed' }])
      await openEdit()
      await checked()
      await get('search-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
    })

    it('repairs a stored query that holds more than a query may', async () => {
      const stored = { ...all(HIGH), watchlist_ids: ['w'] }
      await openEdit({ query_json: stored })
      expect(JSON.parse(get('query-json').element.value)).toEqual(stored)
      await get('query-json').setValue(JSON.stringify(all(HIGH)))
      await submit()
      expect(saves()).toEqual([{ query_json: all(HIGH) }])
    })

    it('shows the question a search came from, and never sends it', async () => {
      await openEdit({ nl_query: '<b>high</b> severity CVEs' })
      expect(get('nl-query').text()).toContain('<b>high</b> severity CVEs')
      await get('search-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
    })

    it('has no line about a question when there is none', async () => {
      await openEdit()
      expect(has('nl-query')).toBe(false)
    })

    it('shows a conflict of names at the name', async () => {
      await openEdit()
      await get('search-name').setValue('Taken')
      api.PATCH.mockResolvedValue(problem(409, undefined, 'another saved search by the same person has this name'))
      await submit()
      expect(get('search-name-error').text()).toBe('another saved search by the same person has this name')
      expect(document.activeElement).toBe(get('search-name').element)
    })

    it.each([
      ['it was deleted or stopped being shared', () => problem(404, undefined, 'not found'), 'This search cannot be saved any more. It was deleted, or it is no longer shared.'],
      ['the caller may not change it', () => problem(403, undefined, 'forbidden'), 'You can no longer change or delete this search. It may not be shared any more, or your role may have changed.'],
      ['the membership ended', () => problem(403, undefined, 'Your membership in this organization has been deactivated.'), 'Your membership in this organization has been deactivated.'],
    ])('says that %s, and keeps what was typed', async (_why, answer, text) => {
      await openEdit()
      await get('search-name').setValue('Renamed')
      api.PATCH.mockResolvedValue(answer())
      await submit()
      expect(get('form-error').text()).toBe(text)
      expect(get('search-name').element.value).toBe('Renamed')
      expect(path()).toBe(EDIT)
    })

    it.each([
      [{ is_shared: false, is_creator: true }, 'member', []],
      [{ is_shared: true, is_creator: true }, 'member', ['This search is shared: everyone in the organization sees what you change.']],
      [{ is_shared: true, is_creator: false }, 'admin', ['Another member made this search. It is shared: everyone in the organization sees what you change.']],
    ])('says at the top who a change concerns: %o', async (search, role, text) => {
      await openEdit(search, role)
      expect(wrapper.findAll('[data-testid="shared-notice"]').map((notice) => notice.text())).toEqual(text)
    })

    describe('of conditions that were changed elsewhere meanwhile', () => {
      const NONE = { ...HIGH, value: 'none' }
      const changeElsewhere = (query_json: unknown) => (answers[SEARCH] = ok(makeSavedSearch({ query_json })))

      it('says so once and keeps what was typed, then replaces them', async () => {
        await openEdit()
        await get('condition-value').setValue('low')
        changeElsewhere(all(NONE))
        await submit()
        expect(saves()).toEqual([])
        expect(get('form-error').text()).toBe(
          'The conditions of this search were changed elsewhere while you were editing. Nothing was saved. Open the search in another tab to see that change, or save again to replace it with yours.',
        )
        expect(get('condition-value').element.value).toBe('low')
        await submit()
        expect(saves()).toEqual([{ query_json: all({ ...HIGH, value: 'low' }) }])
      })

      it('puts the earlier ones back when they are chosen again after that', async () => {
        await openEdit()
        await get('condition-value').setValue('low')
        changeElsewhere(all(NONE))
        await submit()
        await get('condition-value').setValue('high')
        await submit()
        expect(saves()).toEqual([{ query_json: all(HIGH) }])
      })

      it('shows the other changes after that, and puts back what the user chose', async () => {
        await openEdit({ name: 'Before', is_shared: false })
        await get('condition-value').setValue('low')
        await get('search-shared').setValue(true)
        answers[SEARCH] = ok(makeSavedSearch({ query_json: all(NONE), name: 'Theirs', is_shared: true }))
        await submit()
        expect(get('search-name').element.value).toBe('Theirs')
        await get('search-shared').setValue(false)
        await submit()
        expect(saves()).toEqual([{ query_json: all({ ...HIGH, value: 'low' }), is_shared: false }])
      })

      it('says so before it replaces the name too', async () => {
        await openEdit({ name: 'Before' })
        await get('search-name').setValue('Mine')
        await get('condition-value').setValue('low')
        answers[SEARCH] = ok(makeSavedSearch({ query_json: all(NONE), name: 'Theirs' }))
        await submit()
        expect(saves()).toEqual([])
        expect(get('form-error').text()).toContain('The name and conditions of this search were changed elsewhere')
      })

      it('says at the top that the search was shared meanwhile', async () => {
        await openEdit({ is_shared: false })
        await get('condition-value').setValue('low')
        answers[SEARCH] = ok(makeSavedSearch({ query_json: all(NONE), is_shared: true }))
        await submit()
        expect(get('shared-notice').text()).toContain('This search is shared')
      })

      it('does not take sharing that was changed elsewhere for the user\'s', async () => {
        await openEdit({ is_shared: false })
        await get('condition-value').setValue('low')
        answers[SEARCH] = ok(makeSavedSearch({ query_json: all(NONE), is_shared: true }))
        await submit()
        expect(get('search-shared').element.checked).toBe(true)
        await submit()
        expect(saves()).toEqual([{ query_json: all({ ...HIGH, value: 'low' }) }])
      })

      it('saves when they were changed to the same', async () => {
        await openEdit()
        await get('condition-value').setValue('low')
        changeElsewhere(all({ ...HIGH, value: 'low' }))
        await submit()
        expect(saves()).toEqual([{ query_json: all({ ...HIGH, value: 'low' }) }])
      })

      it('renames without a word, since that leaves them alone', async () => {
        await openEdit()
        await get('search-name').setValue('Renamed')
        changeElsewhere(all(NONE))
        await submit()
        expect(saves()).toEqual([{ name: 'Renamed' }])
        await vi.waitFor(() => expect(path()).toBe('/saved-searches/search-001'))
        await flushPromises()
        // Once for the form and once for the page of the search: the save itself asks for nothing.
        expect(api.GET.mock.calls.filter((c) => c[0] === SEARCH)).toHaveLength(2)
      })

      it('sends nothing when the page is left before they are read', async () => {
        await openEdit()
        await get('condition-value').setValue('low')
        let answer!: (result: unknown) => void
        api.GET.mockImplementation((p) =>
          p === SEARCH ? new Promise((resolve) => (answer = resolve)) : Promise.resolve(answers[p]),
        )
        await submit()
        await leaveForm(router, '/saved-searches')
        answer(answers[SEARCH])
        await flushPromises()
        expect(saves()).toEqual([])
        expect(path()).toBe('/saved-searches')
      })

      it('sends nothing when the search cannot be read any more, and says why', async () => {
        await openEdit()
        await get('condition-value').setValue('low')
        answers[SEARCH] = problem(404, undefined, 'not found')
        await submit()
        expect(saves()).toEqual([])
        expect(get('form-error').text()).toBe('This search cannot be saved any more. It was deleted, or it is no longer shared.')
        expect(get('condition-value').element.value).toBe('low')
      })
    })

    describe('whose answer was lost', () => {
      const MAYBE = 'No answer came back, so the changes may have been saved all the same. You can save them again.'
      const lost = problem(503, undefined, 'Could not reach the server. Check your connection and try again.')
      const LOW = all({ ...HIGH, value: 'low' })

      async function loseAnswer(after: unknown) {
        await openEdit({ name: 'Before', is_shared: false })
        await get('condition-value').setValue('low')
        await get('search-shared').setValue(true)
        api.PATCH.mockImplementationOnce(() => {
          answers[SEARCH] = after
          return Promise.resolve(lost)
        })
        await submit()
        api.PATCH.mockClear()
      }

      it('shows the search when it turns out to be saved', async () => {
        await loseAnswer(ok(makeSavedSearch({ name: 'Before', query_json: LOW, is_shared: true })))
        await vi.waitFor(() => expect(path()).toBe('/saved-searches/search-001'))
      })

      it('says so when it is not saved, and saves again', async () => {
        await loseAnswer(ok(makeSavedSearch({ name: 'Before', query_json: all(HIGH), is_shared: false })))
        expect(get('form-error').text()).toBe(MAYBE)
        await submit()
        expect(saves()).toEqual([{ query_json: LOW, is_shared: true }])
      })

      it('sends only the part again that it sent before', async () => {
        await openEdit({ name: 'Before' })
        await get('search-name').setValue('Mine')
        answers[SEARCH] = lost
        api.PATCH.mockResolvedValue(lost)
        await submit()
        await submit()
        expect(saves()).toEqual([{ name: 'Mine' }, { name: 'Mine' }])
      })

      it('sends the earlier values while it cannot tell what is saved', async () => {
        await loseAnswer(lost)
        expect(get('form-error').text()).toBe(MAYBE)
        await get('condition-value').setValue('high')
        await get('search-shared').setValue(false)
        answers[SEARCH] = ok(makeSavedSearch({ name: 'Before', query_json: all(HIGH), is_shared: false }))
        await submit()
        expect(saves()).toEqual([{ query_json: all(HIGH), is_shared: false }])
      })
    })

    describe('of another member’s search', () => {
      const theirs = { is_creator: false, is_shared: true }

      it('goes to the list after an admin stops sharing it, whom it is then hidden from', async () => {
        await openEdit(theirs, 'admin')
        expect(has('unshare-warning')).toBe(false)
        await get('search-shared').setValue(false)
        expect(get('unshare-warning').text()).toBe('Once saved, only the person who made this search can see it. You no longer can.')
        api.PATCH.mockResolvedValue(ok(makeSavedSearch({ is_creator: false, is_shared: false })))
        await submit()
        expect(saves()).toEqual([{ is_shared: false }])
        await vi.waitFor(() => expect(path()).toBe('/saved-searches'))
        // Asked for once, by the form: it could not be loaded again.
        expect(api.GET.mock.calls.filter((c) => c[0] === SEARCH)).toHaveLength(1)
      })

      it('goes to the search after another change', async () => {
        await openEdit(theirs, 'admin')
        await get('search-name').setValue('Renamed')
        api.PATCH.mockResolvedValue(ok(makeSavedSearch({ ...theirs, name: 'Renamed' })))
        await submit()
        await vi.waitFor(() => expect(path()).toBe('/saved-searches/search-001'))
      })
    })

    it('does not warn the person who made a search that they will not see it', async () => {
      await openEdit({ is_shared: true })
      await get('search-shared').setValue(false)
      expect(has('unshare-warning')).toBe(false)
    })
  })
})
