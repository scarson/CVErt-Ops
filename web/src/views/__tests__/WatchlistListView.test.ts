// ABOUTME: Tests for the watchlist list view page.
// ABOUTME: Covers data fetching, table rendering, create/delete flows, and error states.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import WatchlistListView from '@/views/WatchlistListView.vue'
import { bodyText, clickTestId, findTestId, pressEscape, setInputValue } from '@/__tests__/dom'
import { makeOrg, makeUser, makeWatchlist, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { params: Record<string, unknown> }>(() => ({ params: {} })),
  useRouter: vi.fn<() => { push: typeof mockPush }>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: vi.fn<(...args: unknown[]) => unknown>(),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'
const ORG_B_ID = '00000000-0000-0000-0000-000000000002'
const LIST_PATH = '/orgs/{org_id}/watchlists'

function mockListSuccess(items = [makeWatchlist()], nextCursor?: string) {
  mockGET.mockResolvedValueOnce({
    data: { items, next_cursor: nextCursor },
    error: undefined,
  })
}

function mockListError() {
  mockGET.mockResolvedValueOnce({
    data: undefined,
    error: { status: 500, detail: 'internal error' },
  })
}

function mockDeleteSuccess() {
  mockDELETE.mockResolvedValueOnce({
    data: undefined,
    error: undefined,
  })
}

// Gives the user the role in both orgs.
function setRole(role: string) {
  useAuthStore().user = makeUser({
    orgs: [makeOrg({ org_id: TEST_ORG_ID, role }), makeOrg({ org_id: ORG_B_ID, role })],
  })
}

let wrapper: VueWrapper

async function mountView() {
  wrapper = mount(WatchlistListView, {
    attachTo: document.body,
  })
  return wrapper
}

function listedNames() {
  return wrapper.findAll('tbody tr a').map((link) => link.text())
}

describe('WatchlistListView', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockGET.mockReset()
    mockPOST.mockReset()
    mockDELETE.mockReset()

    const auth = useAuthStore()
    auth.activeOrgId = TEST_ORG_ID
    setRole('member')
  })

  afterEach(() => {
    wrapper?.unmount()
  })

  describe('loading state', () => {
    it('shows loading indicator while fetching', async () => {
      mockGET.mockImplementation(() => new Promise(() => {}))
      await mountView()

      expect(wrapper.text()).toContain('Loading')
    })
  })

  describe('rendering with data', () => {
    it('renders page title and subtitle', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Watchlists')
      expect(wrapper.text()).toContain('Track packages and products')
    })

    it('renders watchlists table with data', async () => {
      mockListSuccess([
        makeWatchlist({ id: 'wl-1', name: 'Prod Deps', description: 'Production', item_count: 5 }),
        makeWatchlist({ id: 'wl-2', name: 'Dev Tools', description: 'Development', item_count: 3 }),
      ])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Prod Deps')
      expect(wrapper.text()).toContain('Dev Tools')
    })

    it('displays item counts', async () => {
      mockListSuccess([makeWatchlist({ item_count: 42 })])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('42')
    })

    it('renders watchlist name as link to detail page', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-abc', name: 'My List' })])
      await mountView()
      await flushPromises()

      const link = wrapper.find('a[href="/watchlists/wl-abc"]')
      expect(link.exists()).toBe(true)
      expect(link.text()).toContain('My List')
    })

    it('truncates long descriptions', async () => {
      const longDesc = 'A'.repeat(200)
      mockListSuccess([makeWatchlist({ description: longDesc })])
      await mountView()
      await flushPromises()

      const descCell = wrapper.find('[data-testid="watchlist-description"]')
      expect(descCell.exists()).toBe(true)
      expect(descCell.text()).toBe('A'.repeat(100) + '...')
    })
  })

  describe('empty state', () => {
    it('renders empty state when no watchlists', async () => {
      mockListSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No watchlists yet')
      expect(wrapper.text()).toContain('Create your first watchlist')
    })

    it('shows header create button in empty state', async () => {
      mockListSuccess([])
      await mountView()
      await flushPromises()

      const createBtn = wrapper.find('[data-testid="new-watchlist-btn"]')
      expect(createBtn.exists()).toBe(true)
    })
  })

  describe('error state', () => {
    it('shows error message on fetch failure', async () => {
      mockListError()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load watchlists')
    })
  })

  // The server requires the member role to create or delete a watchlist.
  describe('role', () => {
    it.each(['member', 'admin', 'owner'])('offers create and delete to a role of %s', async (role) => {
      setRole(role)
      mockListSuccess()
      await mountView()
      await flushPromises()

      expect(findTestId('new-watchlist-btn')).not.toBeNull()
      expect(findTestId('delete-watchlist-btn')).not.toBeNull()
    })

    it('shows a viewer the watchlists without create and delete', async () => {
      setRole('viewer')
      mockListSuccess([makeWatchlist({ name: 'Prod Deps' })])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Prod Deps')
      expect(findTestId('new-watchlist-btn')).toBeNull()
      expect(findTestId('delete-watchlist-btn')).toBeNull()
      expect(wrapper.find('table').text()).not.toContain('Actions')
    })

    it('does not tell a viewer to create a watchlist', async () => {
      setRole('viewer')
      mockListSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No watchlists yet')
      expect(wrapper.text()).not.toContain('Create your first watchlist')
    })
  })

  describe('create flow', () => {
    it('has a New Watchlist button', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      const newBtn = wrapper.find('[data-testid="new-watchlist-btn"]')
      expect(newBtn.exists()).toBe(true)
      expect(newBtn.text()).toContain('New Watchlist')
    })

    it('opens create dialog when New Watchlist is clicked', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="new-watchlist-btn"]').trigger('click')
      await flushPromises()

      // Dialog content is rendered via portal to body
      const nameInput = findTestId('watchlist-name-input')
      expect(nameInput).not.toBeNull()
    })

    it('adds watchlist to list after creation', async () => {
      mockListSuccess([])
      await mountView()
      await flushPromises()

      const newEntry = makeWatchlist({ id: 'wl-new', name: 'Brand New' })

      // Open dialog
      await wrapper.find('[data-testid="new-watchlist-btn"]').trigger('click')
      await flushPromises()

      // Simulate the dialog emitting created
      const dialog = wrapper.findComponent({ name: 'CreateWatchlistDialog' })
      expect(dialog.exists()).toBe(true)
      dialog.vm.$emit('created', newEntry)
      await flushPromises()

      expect(wrapper.text()).toContain('Brand New')
    })

    it('puts a created watchlist first, where the server lists it', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'Older' })], 'page-2')
      await mountView()
      await flushPromises()

      wrapper
        .findComponent({ name: 'CreateWatchlistDialog' })
        .vm.$emit('created', makeWatchlist({ id: 'wl-new', name: 'Newest' }))
      await flushPromises()

      expect(listedNames()).toEqual(['Newest', 'Older'])
    })

    it('loads the list again after a create without an answer', async () => {
      mockListSuccess([])
      await mountView()
      await flushPromises()
      mockListSuccess([makeWatchlist({ id: 'wl-new', name: 'Newest' })])
      wrapper.findComponent({ name: 'CreateWatchlistDialog' }).vm.$emit('unconfirmed')
      await flushPromises()
      expect(listedNames()).toEqual(['Newest'])
    })

    it.each(['are still loading', 'failed to load'])(
      'loads the list again after a create when the rows %s',
      async (state) => {
        const gets = holdOrgRequests(mockGET)
        await mountView()
        if (state === 'failed to load') {
          await gets.answer(LIST_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
        }
        const created = makeWatchlist({ id: 'wl-new', name: 'Newest' })

        wrapper.findComponent({ name: 'CreateWatchlistDialog' }).vm.$emit('created', created)
        await flushPromises()
        if (state === 'are still loading') {
          await gets.answer(LIST_PATH, TEST_ORG_ID, ok({ items: [] }))
        }
        await gets.answer(LIST_PATH, TEST_ORG_ID, ok({ items: [created] }))

        expect(listedNames()).toEqual(['Newest'])
      },
    )
  })

  describe('pages after the first', () => {
    function loadMoreButton() {
      return wrapper.find<HTMLButtonElement>('[data-testid="load-more-btn"]')
    }

    it('shows no Load More when the list is complete', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      expect(loadMoreButton().exists()).toBe(false)
    })

    it('appends the next page and stops after the last one', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'First' })], 'page-2')
      await mountView()
      await flushPromises()
      mockListSuccess([makeWatchlist({ id: 'wl-2', name: 'Second' })])

      await loadMoreButton().trigger('click')
      await flushPromises()

      expect(mockGET).toHaveBeenLastCalledWith(LIST_PATH, {
        params: { path: { org_id: TEST_ORG_ID }, query: { cursor: 'page-2' } },
      })
      expect(listedNames()).toEqual(['First', 'Second'])
      expect(loadMoreButton().exists()).toBe(false)
    })

    it('keeps the rows on screen and the button disabled while the next page loads', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'First' })], 'page-2')
      await mountView()
      await flushPromises()
      mockGET.mockImplementation(() => new Promise(() => {}))

      await loadMoreButton().trigger('click')

      expect(listedNames()).toEqual(['First'])
      expect(loadMoreButton().element.disabled).toBe(true)
    })

    it.each(['an error response', 'a thrown request'])(
      'keeps the rows and offers a retry when the next page ends in %s',
      async (outcome) => {
        mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'First' })], 'page-2')
        await mountView()
        await flushPromises()
        if (outcome === 'a thrown request') mockGET.mockRejectedValueOnce(new Error('Network error'))
        else mockListError()

        await loadMoreButton().trigger('click')
        await flushPromises()

        expect(listedNames()).toEqual(['First'])
        expect(wrapper.find('[role="alert"]').text()).toContain('Failed to load more watchlists')

        mockListSuccess([makeWatchlist({ id: 'wl-2', name: 'Second' })])
        await loadMoreButton().trigger('click')
        await flushPromises()

        expect(listedNames()).toEqual(['First', 'Second'])
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      },
    )

    it('loads the next page when every listed watchlist was deleted', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'First' })], 'page-2')
      await mountView()
      await flushPromises()
      mockDeleteSuccess()
      mockListSuccess([makeWatchlist({ id: 'wl-2', name: 'Second' })])

      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      await clickTestId('confirm-delete-btn')
      await flushPromises()

      expect(listedNames()).toEqual(['Second'])
      expect(wrapper.text()).not.toContain('No watchlists yet')
    })

    it("does not append the previous org's next page after an org switch", async () => {
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await gets.answer(
        LIST_PATH,
        TEST_ORG_ID,
        ok({ items: [makeWatchlist({ name: 'Org A List' })], next_cursor: 'page-2' }),
      )
      await loadMoreButton().trigger('click')
      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()
      await gets.answer(
        LIST_PATH,
        ORG_B_ID,
        ok({ items: [makeWatchlist({ name: 'Org B List' })], next_cursor: 'page-2' }),
      )
      await gets.answer(
        LIST_PATH,
        TEST_ORG_ID,
        ok({ items: [makeWatchlist({ name: 'Org A Second' })] }),
      )

      expect(listedNames()).toEqual(['Org B List'])
      expect(loadMoreButton().element.disabled).toBe(false)
    })
  })

  describe('accessibility', () => {
    it('has accessible labels on icon-only action buttons', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      const deleteBtn = findTestId('delete-watchlist-btn')
      expect(deleteBtn).not.toBeNull()
      expect(deleteBtn!.getAttribute('aria-label')).toBe('Delete watchlist')
    })

    it('renders sr-only text in action column header', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      const tableHeaders = wrapper.findAll('th')
      const lastHeader = tableHeaders[tableHeaders.length - 1]
      expect(lastHeader?.text()).toBe('Actions')
      expect(lastHeader?.find('.sr-only').exists()).toBe(true)
    })
  })

  describe('delete flow', () => {
    it('shows delete button per row', async () => {
      mockListSuccess([makeWatchlist()])
      await mountView()
      await flushPromises()

      const deleteBtn = wrapper.find('[data-testid="delete-watchlist-btn"]')
      expect(deleteBtn.exists()).toBe(true)
    })

    it('shows confirmation dialog when delete is clicked', async () => {
      mockListSuccess([makeWatchlist()])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="delete-watchlist-btn"]').trigger('click')
      await flushPromises()

      // AlertDialog content is portaled to body
      expect(bodyText()).toContain('Are you sure')
      expect(bodyText()).toContain('permanently delete')
    })

    it('calls DELETE endpoint on confirmation', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-del' })])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteSuccess()

      await wrapper.find('[data-testid="delete-watchlist-btn"]').trigger('click')
      await flushPromises()

      // Confirm button is in the portal
      const confirmBtn = findTestId('confirm-delete-btn')
      expect(confirmBtn).not.toBeNull()
      confirmBtn!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists/{id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'wl-del' } },
        }),
      )
    })

    it('moves keyboard focus to the heading, since the button is gone', async () => {
      mockListSuccess([makeWatchlist()])
      wrapper = mount(WatchlistListView, { attachTo: document.body })
      await flushPromises()
      findTestId('delete-watchlist-btn')!.focus()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      mockDeleteSuccess()
      await clickTestId('confirm-delete-btn')
      await vi.waitFor(() => expect(document.activeElement).toBe(wrapper.get('h1').element))
      // The dialog gives focus back in a timer, which must leave it there.
      await new Promise((resolve) => setTimeout(resolve, 20))
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it('removes watchlist from list after successful delete', async () => {
      mockListSuccess([
        makeWatchlist({ id: 'wl-1', name: 'Keep Me' }),
        makeWatchlist({ id: 'wl-2', name: 'Delete Me' }),
      ])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteSuccess()

      // Click delete on second row
      const deleteBtns = wrapper.findAll('[data-testid="delete-watchlist-btn"]')
      expect(deleteBtns.length).toBe(2)
      await deleteBtns[1]!.trigger('click')
      await flushPromises()

      // Confirm via portal button
      const confirmBtn = findTestId('confirm-delete-btn')
      expect(confirmBtn).not.toBeNull()
      confirmBtn!.click()
      await flushPromises()

      expect(wrapper.text()).toContain('Keep Me')
      expect(wrapper.text()).not.toContain('Delete Me')
    })
  })

  describe('delete error handling', () => {
    it('stays open until the delete ends, so a failure is seen', async () => {
      const deletes = holdOrgRequests(mockDELETE)
      mockListSuccess()
      await mountView()
      await flushPromises()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      await clickTestId('confirm-delete-btn')

      await pressEscape()
      await deletes.answer(
        '/orgs/{org_id}/watchlists/{id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )
      expect(bodyText()).toContain('Failed to delete watchlist')

      await pressEscape()
      await flushPromises()
      expect(findTestId('confirm-delete-btn')).toBeNull()
    })

    // The answer to an earlier try can be lost after the server deleted the watchlist.
    it('removes a watchlist that the server no longer has', async () => {
      mockListSuccess([makeWatchlist({ name: 'Survivor' })])
      await mountView()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(404, undefined, 'not found'))
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      await clickTestId('confirm-delete-btn')
      await flushPromises()

      expect(findTestId('confirm-delete-btn')).toBeNull()
      expect(wrapper.text()).not.toContain('Survivor')
    })

    it('keeps watchlist in list and shows error when DELETE fails', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-1', name: 'Survivor' })])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      await wrapper.find('[data-testid="delete-watchlist-btn"]').trigger('click')
      await flushPromises()

      const confirmBtn = findTestId('confirm-delete-btn')
      confirmBtn!.click()
      await flushPromises()

      // Watchlist should still be in the list
      expect(wrapper.text()).toContain('Survivor')
      // Error should appear in the dialog
      expect(bodyText()).toContain('Failed to delete watchlist')
    })
  })

  describe('org switch re-fetch', () => {
    it('re-fetches watchlists when activeOrgId changes', async () => {
      const auth = useAuthStore()
      auth.activeOrgId = TEST_ORG_ID
      mockListSuccess([makeWatchlist({ name: 'Org A List' })])
      await mountView()
      await flushPromises()

      mockGET.mockClear()
      mockListSuccess([makeWatchlist({ name: 'Org B List' })])

      auth.activeOrgId = ORG_B_ID
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists',
        expect.objectContaining({
          params: { path: { org_id: ORG_B_ID }, query: { cursor: undefined } },
        }),
      )
    })
  })

  describe('org switch while requests are open', () => {
    async function switchToOrgB() {
      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()
    }

    it("keeps the current org's watchlists when the previous org's list arrives last", async () => {
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(LIST_PATH, ORG_B_ID, ok({ items: [makeWatchlist({ name: 'Org B List' })] }))
      await gets.answer(
        LIST_PATH,
        TEST_ORG_ID,
        ok({ items: [makeWatchlist({ name: 'Org A List' })] }),
      )

      expect(wrapper.text()).toContain('Org B List')
      expect(wrapper.text()).not.toContain('Org A List')
    })

    it.each(['an error response', 'a thrown request'])(
      "keeps the current org's watchlists when the previous org's list ends in %s",
      async (outcome) => {
        const gets = holdOrgRequests(mockGET)
        await mountView()
        await switchToOrgB()

        await gets.answer(
          LIST_PATH,
          ORG_B_ID,
          ok({ items: [makeWatchlist({ name: 'Org B List' })] }),
        )
        if (outcome === 'a thrown request') {
          await gets.fail(LIST_PATH, TEST_ORG_ID)
        } else {
          await gets.answer(LIST_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
        }

        expect(wrapper.text()).toContain('Org B List')
        expect(wrapper.text()).not.toContain('Failed to load watchlists')
      },
    )

    it("keeps loading until the current org's list arrives", async () => {
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(
        LIST_PATH,
        TEST_ORG_ID,
        ok({ items: [makeWatchlist({ name: 'Org A List' })] }),
      )

      expect(wrapper.text()).toContain('Loading watchlists')
      expect(wrapper.text()).not.toContain('Org A List')
    })

    it('closes the delete confirmation, so it cannot delete in the other org', async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-a' })])
      await mountView()
      await flushPromises()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      expect(findTestId('confirm-delete-btn')).not.toBeNull()

      mockListSuccess([])
      await switchToOrgB()

      expect(findTestId('confirm-delete-btn')).toBeNull()
    })

    it("deletes in the row's own org when the switch has not reached the view", async () => {
      mockListSuccess([makeWatchlist({ id: 'wl-a' })])
      await mountView()
      await flushPromises()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      mockDeleteSuccess()
      mockListSuccess([])

      useAuthStore().activeOrgId = ORG_B_ID
      findTestId('confirm-delete-btn')!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledExactlyOnceWith(
        '/orgs/{org_id}/watchlists/{id}',
        expect.objectContaining({ params: { path: { org_id: TEST_ORG_ID, id: 'wl-a' } } }),
      )
    })

    it("leaves a delete in the current org alone when the previous org's delete fails", async () => {
      const deletes = holdOrgRequests(mockDELETE)
      mockListSuccess([makeWatchlist({ id: 'wl-a' })])
      await mountView()
      await flushPromises()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      await clickTestId('confirm-delete-btn')

      mockListSuccess([makeWatchlist({ id: 'wl-b' })])
      await switchToOrgB()
      await clickTestId('delete-watchlist-btn')
      await flushPromises()
      await clickTestId('confirm-delete-btn')
      await flushPromises()
      await deletes.answer(
        '/orgs/{org_id}/watchlists/{id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )

      expect(bodyText()).not.toContain('Failed to delete watchlist')
      expect(findTestId('confirm-delete-btn')!.textContent).toContain('Deleting')
      expect(mockDELETE).toHaveBeenLastCalledWith(
        '/orgs/{org_id}/watchlists/{id}',
        expect.objectContaining({ params: { path: { org_id: ORG_B_ID, id: 'wl-b' } } }),
      )
    })

    it('does not list a watchlist whose create finished in the previous org', async () => {
      const posts = holdOrgRequests(mockPOST)
      mockListSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('new-watchlist-btn')
      await flushPromises()
      await setInputValue('watchlist-name-input', 'Org A List')
      await flushPromises()
      await clickTestId('create-watchlist-btn')

      mockListSuccess([makeWatchlist({ name: 'Org B List' })])
      await switchToOrgB()
      await posts.answer(LIST_PATH, TEST_ORG_ID, ok(makeWatchlist({ name: 'Org A List' })))

      expect(wrapper.text()).toContain('Org B List')
      expect(wrapper.text()).not.toContain('Org A List')
    })
  })

  describe('API integration', () => {
    it('fetches watchlists with correct URL and options', async () => {
      mockListSuccess()
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID }, query: { cursor: undefined } },
        }),
      )
    })
  })
})
