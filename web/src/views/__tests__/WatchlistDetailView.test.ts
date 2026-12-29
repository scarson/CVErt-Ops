// ABOUTME: Tests for the watchlist detail view page.
// ABOUTME: Covers loading, 404, inline editing, items table, add/remove item flows.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { answerUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import WatchlistDetailView from '@/views/WatchlistDetailView.vue'
import { clickTestId, findTestId, getInput, loseFocus, setInputValue } from '@/__tests__/dom'
import {
  makeOrg,
  makeUser,
  makeWatchlist as buildWatchlist,
  makeWatchlistItem as makePackageItem,
  ok,
  problem,
} from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

let mockRouteParams: Record<string, string> = { id: 'wl-123' }
const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { params: Record<string, string> }>(() => ({ params: mockRouteParams })),
  useRouter: vi.fn<() => { push: typeof mockPush }>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'
const ORG_B_ID = '00000000-0000-0000-0000-000000000002'

function makeWatchlist(overrides: Parameters<typeof buildWatchlist>[0] = {}) {
  return buildWatchlist({ id: 'wl-123', name: 'Production Deps', item_count: 3, ...overrides })
}

function makeCpeItem(overrides: Parameters<typeof makePackageItem>[0] = {}) {
  return makePackageItem({
    id: 'item-002',
    item_type: 'cpe',
    ecosystem: undefined,
    package_name: undefined,
    cpe_normalized: 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',
    created_at: '2025-01-12T00:00:00Z',
    ...overrides,
  })
}

function mockWatchlistSuccess(wl = makeWatchlist()) {
  mockGET.mockResolvedValueOnce({
    data: wl,
    error: undefined,
  })
}

function mockWatchlistNotFound() {
  mockGET.mockResolvedValueOnce({
    data: undefined,
    error: { status: 404, detail: 'watchlist not found' },
  })
}

function mockItemsSuccess(items: unknown[] = [], nextCursor?: string) {
  mockGET.mockResolvedValueOnce({
    data: { items, next_cursor: nextCursor },
    error: undefined,
  })
}

function mockPatchSuccess(wl = makeWatchlist()) {
  mockPATCH.mockResolvedValueOnce(ok(wl))
}

function mockDeleteItemSuccess() {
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
  wrapper = mount(WatchlistDetailView, {
    attachTo: document.body,
  })
  return wrapper
}

describe('WatchlistDetailView', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockGET.mockReset()
    mockDELETE.mockReset()
    mockRouteParams = { id: 'wl-123' }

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

  describe('404 state', () => {
    it('shows not found message when watchlist returns 404', async () => {
      mockWatchlistNotFound()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Watchlist not found')
    })
  })

  describe('error state', () => {
    it('shows error message when API returns 500', async () => {
      mockGET.mockResolvedValueOnce({
        data: undefined,
        error: { status: 500, detail: 'internal error' },
      })
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load watchlist')
    })

    it('shows error when fetching items fails (network error)', async () => {
      mockWatchlistSuccess()
      mockGET.mockRejectedValueOnce(new Error('Network error'))

      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load items')
    })
  })

  describe('rendering with data', () => {
    it('renders watchlist name and description', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Production Deps')
      expect(wrapper.text()).toContain('Tracks production packages')
    })

    it('renders items table with package items', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        makePackageItem({ id: 'p1', ecosystem: 'npm', package_name: 'lodash' }),
        makePackageItem({ id: 'p2', ecosystem: 'pypi', package_name: 'requests' }),
      ])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('npm/lodash')
      expect(wrapper.text()).toContain('pypi/requests')
    })

    it('renders items table with CPE items', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        makeCpeItem({
          id: 'c1',
          cpe_normalized: 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',
        }),
      ])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('cpe:2.3:a:apache:log4j')
    })

    it('shows a stored namespace and says that matching does not use it', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        makePackageItem({ id: 'p1', package_name: 'node', namespace: '@types' }),
        makePackageItem({ id: 'p2', package_name: '@types/node' }),
      ])
      await mountView()
      await flushPromises()

      const row = wrapper.find('[data-testid="item-row-p1"]')
      expect(row.find('[data-testid="item-identifier"]').text()).toBe('npm/node')
      expect(row.find('[data-testid="item-namespace-note"]').text()).toBe(
        'Namespace @types is not used for matching.',
      )
      expect(
        wrapper.find('[data-testid="item-row-p2"] [data-testid="item-namespace-note"]').exists(),
      ).toBe(false)
    })

    it('tells two versions of a package apart', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        makePackageItem({ id: 'p1', version: '4.17.20' }),
        makePackageItem({ id: 'p2', version: '4.17.21' }),
        makePackageItem({ id: 'p3' }),
      ])
      await mountView()
      await flushPromises()

      expect(wrapper.findAll('[data-testid="item-identifier"]').map((cell) => cell.text())).toEqual([
        'npm/lodash 4.17.20',
        'npm/lodash 4.17.21',
        'npm/lodash',
      ])
      expect(wrapper.findAll('[data-testid="delete-item-btn"]').map((b) => b.attributes('aria-label'))).toEqual([
        'Remove npm/lodash 4.17.20',
        'Remove npm/lodash 4.17.21',
        'Remove npm/lodash',
      ])
    })

    it('renders a CVE item by its ID', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        { id: 'v1', item_type: 'cve', cve_id: 'CVE-2024-3094', created_at: '2025-01-12T00:00:00Z' },
      ])
      await mountView()
      await flushPromises()

      const row = wrapper.find('[data-testid="item-row-v1"]')
      expect(row.find('[data-testid="item-identifier"]').text()).toBe('CVE-2024-3094')
      expect(row.find('[data-testid="item-type-badge"]').text()).toBe('cve')
    })

    it('says when the table shows only part of a long watchlist', async () => {
      mockWatchlistSuccess(makeWatchlist({ item_count: 1200 }))
      mockItemsSuccess([makePackageItem()], 'next-page')
      await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="items-partial-note"]').text()).toContain('1 of 1200')
    })

    it('does not show the partial note when every item is on the page', async () => {
      mockWatchlistSuccess(makeWatchlist({ item_count: 1 }))
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="items-partial-note"]').exists()).toBe(false)
    })

    it('renders empty items state', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No items in this watchlist')
      expect(wrapper.text()).toContain('Add packages or CPE patterns to monitor')
    })

    it('has back link to watchlists', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      const backLink = wrapper.find('a[href="/watchlists"]')
      expect(backLink.exists()).toBe(true)
    })
  })

  // The server requires the member role to change a watchlist or its items.
  describe('role', () => {
    const CHANGE_CONTROLS = ['edit-name-btn', 'add-item-btn-trigger', 'delete-item-btn']

    it.each(['member', 'admin', 'owner'])('offers every change to a role of %s', async (role) => {
      setRole(role)
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      expect(CHANGE_CONTROLS.filter((id) => findTestId(id) === null)).toEqual([])
    })

    it('shows a viewer the watchlist and its items without the changes', async () => {
      setRole('viewer')
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Production Deps')
      expect(wrapper.text()).toContain('npm/lodash')
      expect(CHANGE_CONTROLS.filter((id) => findTestId(id) !== null)).toEqual([])
      expect(wrapper.find('table').text()).not.toContain('Actions')
    })

    it('does not tell a viewer to add items', async () => {
      setRole('viewer')
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No items in this watchlist')
      expect(wrapper.text()).not.toContain('Add packages')
    })
  })

  describe('accessibility', () => {
    it('has accessible labels on icon-only action buttons', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      const editBtn = findTestId('edit-name-btn')
      expect(editBtn!.getAttribute('aria-label')).toBe('Edit watchlist name')

      const deleteItemBtn = findTestId('delete-item-btn')
      expect(deleteItemBtn!.getAttribute('aria-label')).toBe('Remove npm/lodash')
    })

    it('has accessible labels on inline edit buttons', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      await clickTestId('edit-name-btn')
      await flushPromises()

      const saveBtn = findTestId('save-name-btn')
      expect(saveBtn!.getAttribute('aria-label')).toBe('Save name')

      const cancelBtn = findTestId('cancel-name-btn')
      expect(cancelBtn!.getAttribute('aria-label')).toBe('Cancel editing')
    })
  })

  describe('edit mode', () => {
    it('clicking name switches to edit input', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      await clickTestId('edit-name-btn')
      await flushPromises()

      const input = findTestId('edit-name-input') as HTMLInputElement
      expect(input).not.toBeNull()
      expect(input.value).toBe('Production Deps')
      expect(input.maxLength).toBe(255)
    })

    it('provides accessible labels for inline edit inputs', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      // Enter edit mode
      await clickTestId('edit-name-btn')
      await flushPromises()

      const nameInput = findTestId('edit-name-input')
      expect(nameInput).not.toBeNull()
      expect(nameInput!.getAttribute('aria-label')).toBe('Watchlist name')

      const descInput = findTestId('edit-description-input')
      expect(descInput).not.toBeNull()
      expect(descInput!.getAttribute('aria-label')).toBe('Watchlist description')
      expect(descInput!.getAttribute('maxlength')).toBe('1000')
    })

    it('save calls PATCH and updates display', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      // Enter edit mode
      await clickTestId('edit-name-btn')
      await flushPromises()

      // Change name
      await setInputValue('edit-name-input', 'Updated Name')
      await flushPromises()

      // Mock PATCH response
      mockPatchSuccess(makeWatchlist({ name: 'Updated Name' }))

      // Save
      await clickTestId('save-name-btn')
      await flushPromises()

      expect(mockPATCH).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists/{id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'wl-123' } },
          // Only the changed field is sent: an omitted field keeps its value.
          body: { name: 'Updated Name' },
        }),
      )

      // Verify the name was updated in the display
      expect(wrapper.text()).toContain('Updated Name')
    })
  })

  describe('edit mode error handling', () => {
    it('shows error, keeps what was typed, and still has the original name when save PATCH fails', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      // Enter edit mode
      await clickTestId('edit-name-btn')
      await flushPromises()

      // Change name
      await setInputValue('edit-name-input', 'New Name')
      await flushPromises()

      // Mock failed PATCH
      mockPATCH.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      await clickTestId('save-name-btn')
      await flushPromises()

      // Should show error
      expect(wrapper.text()).toContain('Failed to save')
      expect(getInput('edit-name-input').value).toBe('New Name')

      // Original name should still be displayed after exiting edit mode
      await clickTestId('cancel-name-btn')
      answerUnsavedChanges(true)
      await flushPromises()
      expect(wrapper.text()).toContain('Production Deps')
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    })

    describe('without an answer', () => {
      const MAY_BE_SAVED =
        'No answer came back, so the changes may have been saved all the same. You can save them again.'

      async function saveWithoutAnswer(stored: unknown) {
        mockWatchlistSuccess()
        mockItemsSuccess([])
        await mountView()
        await flushPromises()
        await clickTestId('edit-name-btn')
        await flushPromises()
        await setInputValue('edit-name-input', 'New Name')
        mockPATCH.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
        mockGET.mockResolvedValueOnce(stored)
        await clickTestId('save-name-btn')
        await flushPromises()
      }

      it('closes the fields when the changes are stored', async () => {
        await saveWithoutAnswer(ok(makeWatchlist({ name: 'New Name' })))
        expect(findTestId('edit-name-input')).toBeNull()
        expect(findTestId('watchlist-name')!.textContent).toContain('New Name')
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      })

      it.each([
        ['they are not stored', ok(makeWatchlist())],
        ['the watchlist does not load either', problem(503, undefined, 'Could not reach the server.')],
      ])('keeps the text and says what is known when %s', async (_what, stored) => {
        await saveWithoutAnswer(stored)
        expect(getInput('edit-name-input').value).toBe('New Name')
        expect(wrapper.get('[role="alert"]').text()).toBe(MAY_BE_SAVED)
      })
    })

    it('shows why a name is refused', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('edit-name-btn')
      await flushPromises()
      await setInputValue('edit-name-input', 'New Name')
      mockPATCH.mockResolvedValueOnce(problem(409, undefined, 'watchlist name already exists'))
      await clickTestId('save-name-btn')
      await flushPromises()
      expect(wrapper.get('[role="alert"]').text()).toBe('watchlist name already exists')
    })
  })

  describe('delete item', () => {
    it('calls DELETE endpoint and removes item from list', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([
        makePackageItem({ id: 'item-keep', package_name: 'kept-pkg' }),
        makePackageItem({ id: 'item-del', package_name: 'deleted-pkg' }),
      ])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteItemSuccess()

      // Click delete on the second item
      const deleteBtns = wrapper.findAll('[data-testid="delete-item-btn"]')
      expect(deleteBtns.length).toBe(2)
      await deleteBtns[1]!.trigger('click')
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists/{id}/items/{item_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'wl-123', item_id: 'item-del' } },
        }),
      )

      expect(wrapper.text()).toContain('kept-pkg')
      expect(wrapper.text()).not.toContain('deleted-pkg')
    })

    const ITEM_PATH = '/orgs/{org_id}/watchlists/{id}/items/{item_id}'

    it('sends one delete for a double click, and clears the error of a failed one on retry', async () => {
      const deletes = holdOrgRequests(mockDELETE)
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      await clickTestId('delete-item-btn')
      await flushPromises()
      await clickTestId('delete-item-btn')
      expect(mockDELETE).toHaveBeenCalledOnce()

      await deletes.answer(ITEM_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
      expect(wrapper.find('[role="alert"]').text()).toContain('Failed to delete item')

      await clickTestId('delete-item-btn')
      await deletes.answer(ITEM_PATH, TEST_ORG_ID, { data: undefined, error: undefined })
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.text()).toContain('No items in this watchlist')
    })

    it('keeps saying that the items could not be loaded after an added one is deleted', async () => {
      mockWatchlistSuccess()
      mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
      await mountView()
      await flushPromises()
      wrapper.findComponent({ name: 'AddItemDialog' }).vm.$emit('added', makePackageItem())
      await flushPromises()
      mockDeleteItemSuccess()

      await clickTestId('delete-item-btn')
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load items')
      expect(wrapper.text()).not.toContain('No items in this watchlist')
    })

    // The answer to an earlier try can be lost after the server removed the item.
    it.each([
      ['heading of the items, when the button is gone', ok(undefined), () => wrapper.get('h2').element],
      ['button, when the item stays', problem(500, undefined, 'internal error'), () => findTestId('delete-item-btn')],
    ])('moves keyboard focus to the %s', async (_where, answer, target) => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      const deletes = holdOrgRequests(mockDELETE)
      await mountView()
      await flushPromises()
      findTestId('delete-item-btn')!.focus()
      await clickTestId('delete-item-btn')
      await flushPromises()
      loseFocus()
      await deletes.answer('/orgs/{org_id}/watchlists/{id}/items/{item_id}', TEST_ORG_ID, answer)
      expect(document.activeElement).toBe(target())
    })

    it('removes an item that the server no longer has', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(404, undefined, 'not found'))
      await clickTestId('delete-item-btn')
      await flushPromises()

      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.text()).toContain('No items in this watchlist')
    })

    it('shows error and keeps item when DELETE fails', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem({ id: 'item-1', package_name: 'survivor-pkg' })])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      const deleteBtn = wrapper.find('[data-testid="delete-item-btn"]')
      await deleteBtn.trigger('click')
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to delete item')
      expect(wrapper.text()).toContain('survivor-pkg')
    })
  })

  describe('item pages after the first', () => {
    const ITEMS_PATH = '/orgs/{org_id}/watchlists/{id}/items'

    function loadMoreButton() {
      return wrapper.find<HTMLButtonElement>('[data-testid="load-more-btn"]')
    }

    function listedItems() {
      return wrapper.findAll('[data-testid="item-identifier"]').map((cell) => cell.text())
    }

    // Shows a watchlist of three items with one per page.
    async function mountFirstPage() {
      mockWatchlistSuccess(makeWatchlist({ item_count: 3 }))
      mockItemsSuccess([makePackageItem({ id: 'i-1', package_name: 'one' })], 'page-2')
      await mountView()
      await flushPromises()
    }

    it('appends the next page and stops after the last one', async () => {
      await mountFirstPage()
      mockItemsSuccess([
        makePackageItem({ id: 'i-2', package_name: 'two' }),
        makePackageItem({ id: 'i-3', package_name: 'three' }),
      ])

      await loadMoreButton().trigger('click')
      await flushPromises()

      expect(mockGET).toHaveBeenLastCalledWith(ITEMS_PATH, {
        params: { path: { org_id: TEST_ORG_ID, id: 'wl-123' }, query: { cursor: 'page-2' } },
      })
      expect(listedItems()).toEqual(['npm/one', 'npm/two', 'npm/three'])
      expect(loadMoreButton().exists()).toBe(false)
      expect(findTestId('items-partial-note')).toBeNull()
    })

    it.each(['an error response', 'a thrown request'])(
      'keeps the rows and offers a retry when the next page ends in %s',
      async (outcome) => {
        await mountFirstPage()
        if (outcome === 'a thrown request') mockGET.mockRejectedValueOnce(new Error('Network error'))
        else mockGET.mockResolvedValueOnce({ data: undefined, error: { status: 500 } })

        await loadMoreButton().trigger('click')
        await flushPromises()

        expect(listedItems()).toEqual(['npm/one'])
        expect(wrapper.find('[role="alert"]').text()).toContain('Failed to load more items')
        expect(loadMoreButton().element.disabled).toBe(false)
      },
    )

    // Items are listed in ID order, so an item added here can also be on a later page.
    it('lists an added item once when a later page also holds it', async () => {
      await mountFirstPage()
      const added = makePackageItem({ id: 'i-9', package_name: 'added' })
      wrapper.findComponent({ name: 'AddItemDialog' }).vm.$emit('added', added)
      await flushPromises()
      expect(findTestId('items-partial-note')!.textContent).toContain('2 of 4')
      mockItemsSuccess([makePackageItem({ id: 'i-2', package_name: 'two' }), added])

      await loadMoreButton().trigger('click')
      await flushPromises()

      expect(listedItems()).toEqual(['npm/one', 'npm/added', 'npm/two'])
    })

    it('loads the next page when every listed item was removed', async () => {
      await mountFirstPage()
      mockDELETE.mockReset()
      mockDeleteItemSuccess()
      mockItemsSuccess([makePackageItem({ id: 'i-2', package_name: 'two' })], 'page-3')

      await clickTestId('delete-item-btn')
      await flushPromises()

      expect(listedItems()).toEqual(['npm/two'])
      expect(findTestId('items-partial-note')!.textContent).toContain('1 of 2')
      expect(wrapper.text()).not.toContain('No items in this watchlist')
    })
  })

  describe('after an added item without an answer', () => {
    const unconfirmed = async () => {
      wrapper.findComponent({ name: 'AddItemDialog' }).vm.$emit('unconfirmed')
      await flushPromises()
    }

    it('loads the items and their number again', async () => {
      mockWatchlistSuccess(makeWatchlist({ item_count: 1 }))
      mockItemsSuccess([makePackageItem({ id: 'i-1', package_name: 'one' })], 'page-2')
      await mountView()
      await flushPromises()
      mockItemsSuccess([makePackageItem({ id: 'i-0', package_name: 'added' })], 'page-2')
      mockWatchlistSuccess(makeWatchlist({ item_count: 2 }))
      await unconfirmed()

      expect(wrapper.text()).toContain('npm/added')
      expect(findTestId('items-partial-note')!.textContent).toContain('1 of 2')
    })

    it('keeps the page when the items do not load either', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem({ id: 'i-1', package_name: 'one' })])
      await mountView()
      await flushPromises()
      mockGET.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))
      await unconfirmed()

      expect(wrapper.get('[role="alert"]').text()).toBe(
        'Could not reach the server. The list below may be incomplete or out of date.',
      )
      expect(wrapper.text()).toContain('npm/one')
    })

    // The answer on its way may be from before the second try.
    it('loads the items once more when the second try works meanwhile', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()
      let answerItems!: (result: unknown) => void
      mockGET.mockReturnValueOnce(new Promise((resolve) => (answerItems = resolve)))
      await unconfirmed()
      const added = makePackageItem({ package_name: 'added' })
      mockItemsSuccess([added])
      mockWatchlistSuccess()
      wrapper.findComponent({ name: 'AddItemDialog' }).vm.$emit('added', added)
      await flushPromises()
      answerItems(ok({ items: [] }))
      await flushPromises()

      expect(wrapper.text().split('npm/added')).toHaveLength(2)
    })

    it('drops a later page that was asked for before', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem({ id: 'i-1', package_name: 'one' })], 'page-2')
      await mountView()
      await flushPromises()
      let answerPage!: (result: unknown) => void
      mockGET.mockReturnValueOnce(new Promise((resolve) => (answerPage = resolve)))
      await clickTestId('load-more-btn')
      mockItemsSuccess([makePackageItem({ id: 'i-0', package_name: 'added' })], 'page-1')
      mockWatchlistSuccess()
      await unconfirmed()
      answerPage(ok({ items: [makePackageItem({ id: 'i-2', package_name: 'two' })] }))
      await flushPromises()

      expect(wrapper.text()).toContain('npm/added')
      expect(wrapper.text()).not.toContain('npm/two')
      expect((findTestId('load-more-btn') as HTMLButtonElement).disabled).toBe(false)
    })

    describe('while another request is under way', () => {
      const WATCHLIST = '/orgs/{org_id}/watchlists/{id}'
      const ITEMS = `${WATCHLIST}/items`
      const ITEM = `${ITEMS}/{item_id}`
      const one = makePackageItem({ id: 'i-1', package_name: 'one' })
      const two = makePackageItem({ id: 'i-2', package_name: 'two' })
      const page = (...listed: unknown[]) => ok({ items: listed, next_cursor: 'page-2' })
      const counted = (item_count: number) => ok(makeWatchlist({ item_count }))
      const partialNote = () => findTestId('items-partial-note')!.textContent
      const loadMore = () => findTestId('load-more-btn') as HTMLButtonElement

      let gets: ReturnType<typeof holdOrgRequests>
      let deletes: ReturnType<typeof holdOrgRequests>

      // Shows two of five items, and holds every later request.
      beforeEach(async () => {
        mockWatchlistSuccess(makeWatchlist({ item_count: 5 }))
        mockItemsSuccess([one, two], 'page-2')
        await mountView()
        await flushPromises()
        gets = holdOrgRequests(mockGET)
        deletes = holdOrgRequests(mockDELETE)
      })

      const added = async (item: unknown) => {
        wrapper.findComponent({ name: 'AddItemDialog' }).vm.$emit('added', item)
        await flushPromises()
      }

      it('offers no later page until the items are loaded', async () => {
        await unconfirmed()
        expect(loadMore().disabled).toBe(true)
        await gets.answer(ITEMS, TEST_ORG_ID, page(one, two))
        expect(loadMore().disabled).toBe(false)
      })

      it('offers a later page again when the items do not load', async () => {
        await unconfirmed()
        await gets.answer(ITEMS, TEST_ORG_ID, problem(503, undefined, 'Could not reach the server.'))
        expect(loadMore().disabled).toBe(false)
      })

      it('does not list an item again that was removed before the answer', async () => {
        await unconfirmed()
        await clickTestId('delete-item-btn')
        await deletes.answer(ITEM, TEST_ORG_ID, ok(undefined))
        await gets.answer(ITEMS, TEST_ORG_ID, page(one, two))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(5))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(4))

        expect(wrapper.text()).not.toContain('npm/one')
        expect(partialNote()).toContain('1 of 4')
      })

      it('waits for the items when every listed one was removed meanwhile', async () => {
        await unconfirmed()
        for (const _item of [one, two]) {
          await clickTestId('delete-item-btn')
          await deletes.answer(ITEM, TEST_ORG_ID, ok(undefined))
        }
        const three = makePackageItem({ id: 'i-3', package_name: 'three' })
        await gets.answer(ITEMS, TEST_ORG_ID, page(three))

        expect(wrapper.text()).toContain('npm/three')
        expect(loadMore().disabled).toBe(false)
      })

      it('keeps the latest number when an earlier one arrives after it', async () => {
        let answerFirst!: (result: unknown) => void
        mockGET.mockReturnValueOnce(Promise.resolve(page(one, two)))
        mockGET.mockReturnValueOnce(new Promise((resolve) => (answerFirst = resolve)))
        mockGET.mockReturnValueOnce(Promise.resolve(counted(4)))
        await unconfirmed()
        await clickTestId('delete-item-btn')
        await deletes.answer(ITEM, TEST_ORG_ID, ok(undefined))
        answerFirst(counted(5))
        await flushPromises()

        expect(partialNote()).toContain('1 of 4')
      })

      it('counts a removal once that ends after the items were loaded', async () => {
        await clickTestId('delete-item-btn')
        await unconfirmed()
        await gets.answer(ITEMS, TEST_ORG_ID, page(two))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(4))
        await deletes.answer(ITEM, TEST_ORG_ID, ok(undefined))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(4))

        expect(partialNote()).toContain('1 of 4')
      })

      it('lists and counts an item once that is listed before its answer comes', async () => {
        const three = makePackageItem({ id: 'i-3', package_name: 'three' })
        await unconfirmed()
        await gets.answer(ITEMS, TEST_ORG_ID, page(one, two, three))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(6))
        await added(three)
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(6))

        expect(wrapper.text().split('npm/three')).toHaveLength(2)
        expect(partialNote()).toContain('3 of 6')
      })

      it('keeps the name being edited when the number of items does not load', async () => {
        await clickTestId('edit-name-btn')
        await flushPromises()
        await setInputValue('edit-name-input', 'New Name')
        await unconfirmed()
        await gets.answer(ITEMS, TEST_ORG_ID, page(one, two))
        await gets.answer(WATCHLIST, TEST_ORG_ID, problem(503, undefined, 'Could not reach the server.'))

        expect(getInput('edit-name-input').value).toBe('New Name')
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      })

      it('keeps a name that was saved after the number of items was asked for', async () => {
        await unconfirmed()
        await clickTestId('edit-name-btn')
        await flushPromises()
        await setInputValue('edit-name-input', 'New Name')
        mockPatchSuccess(makeWatchlist({ name: 'New Name', item_count: 5 }))
        await clickTestId('save-name-btn')
        await flushPromises()
        await gets.answer(ITEMS, TEST_ORG_ID, page(one, two))
        await gets.answer(WATCHLIST, TEST_ORG_ID, counted(6))

        expect(findTestId('watchlist-name')!.textContent).toContain('New Name')
        expect(partialNote()).toContain('2 of 6')
      })
    })
  })

  describe('add item flow', () => {
    it('clicking Add Item opens dialog', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="add-item-btn-trigger"]').trigger('click')
      await flushPromises()

      // Dialog content is in portal
      expect(findTestId('item-type-package')).not.toBeNull()
    })

    it('adds item to list after dialog emits added', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()

      // Open dialog
      await wrapper.find('[data-testid="add-item-btn-trigger"]').trigger('click')
      await flushPromises()

      // Simulate AddItemDialog emitting 'added'
      const dialog = wrapper.findComponent({ name: 'AddItemDialog' })
      expect(dialog.exists()).toBe(true)

      const newItem = makePackageItem({ id: 'item-new', package_name: 'express' })
      dialog.vm.$emit('added', newItem)
      await flushPromises()

      expect(wrapper.text()).toContain('npm/express')
    })
  })

  describe('org switch navigation', () => {
    it('navigates to /watchlists when activeOrgId changes', async () => {
      const auth = useAuthStore()
      auth.activeOrgId = TEST_ORG_ID
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      mockPush.mockClear()
      auth.activeOrgId = ORG_B_ID
      await flushPromises()

      expect(mockPush).toHaveBeenCalledWith('/watchlists')
    })

    it("acts in the watchlist's own org until the page is left", async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem({ id: 'item-a' })])
      await mountView()
      await flushPromises()
      mockDELETE.mockReset()
      mockDeleteItemSuccess()

      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()
      await clickTestId('delete-item-btn')
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledExactlyOnceWith(
        '/orgs/{org_id}/watchlists/{id}/items/{item_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'wl-123', item_id: 'item-a' } },
        }),
      )
    })

    it('closes the Add Item dialog, so it cannot post to the other org', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('add-item-btn-trigger')
      await flushPromises()
      expect(findTestId('add-item-btn')).not.toBeNull()

      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()

      expect(findTestId('add-item-btn')).toBeNull()
    })
  })

  describe('API integration', () => {
    it('fetches watchlist and items with correct URLs', async () => {
      mockWatchlistSuccess()
      mockItemsSuccess([makePackageItem()])
      await mountView()
      await flushPromises()

      // First call: fetch watchlist
      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists/{id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'wl-123' } },
        }),
      )

      // Second call: fetch items
      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/watchlists/{id}/items',
        expect.objectContaining({
          params: {
            path: { org_id: TEST_ORG_ID, id: 'wl-123' },
            query: { cursor: undefined },
          },
        }),
      )
    })
  })
})
