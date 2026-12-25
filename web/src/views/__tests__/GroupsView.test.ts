// ABOUTME: Tests for the groups management page view.
// ABOUTME: Covers group listing, create/edit/delete flows, member management, RBAC visibility, and states.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import GroupsView from '@/views/GroupsView.vue'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  pressEscape,
  setInputValue,
} from '@/__tests__/dom'
import { makeGroup, makeMember, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { params: Record<string, never> }>(() => ({ params: {} })),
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
const GROUPS_PATH = '/orgs/{org_id}/groups'
const GROUP_MEMBERS_PATH = '/orgs/{org_id}/groups/{group_id}/members'
const TEST_USER_ID = '00000000-0000-0000-0000-000000000099'

function mockGroupsSuccess(groups = [makeGroup()]) {
  mockGET.mockResolvedValueOnce({
    data: { items: groups },
    error: undefined,
  })
}

function mockGroupsError() {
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

function setupAuthStore(role: string) {
  const auth = useAuthStore()
  auth.activeOrgId = TEST_ORG_ID
  auth.user = makeUser({
    user_id: TEST_USER_ID,
    email: 'me@example.com',
    display_name: 'Current User',
    orgs: [
      makeOrg({ org_id: TEST_ORG_ID, name: 'Test Org', role }),
      makeOrg({ org_id: ORG_B_ID, name: 'Org B', role }),
    ],
  })
  return auth
}

let wrapper: VueWrapper

async function mountView() {
  wrapper = mount(GroupsView, {
    attachTo: document.body,
  })
  return wrapper
}

describe('GroupsView', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockGET.mockReset()
    mockPOST.mockReset()
    mockDELETE.mockReset()
  })

  afterEach(() => {
    wrapper?.unmount()
    cleanupPortals()
  })

  describe('loading state', () => {
    it('shows loading indicator while fetching', async () => {
      setupAuthStore('admin')
      mockGET.mockImplementation(() => new Promise(() => {}))
      await mountView()

      expect(wrapper.text()).toContain('Loading')
    })
  })

  describe('error state', () => {
    it('shows error message on fetch failure', async () => {
      setupAuthStore('admin')
      mockGroupsError()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load groups')
    })
  })

  describe('rendering with data', () => {
    it('renders page title and subtitle', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Groups')
      expect(wrapper.text()).toContain('Organize members into groups')
    })

    it('renders groups table with data', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([
        makeGroup({ id: 'g1', name: 'Engineering', description: 'Dev team' }),
        makeGroup({ id: 'g2', name: 'Security', description: 'Security team' }),
      ])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Engineering')
      expect(wrapper.text()).toContain('Security')
      expect(wrapper.text()).toContain('Dev team')
      expect(wrapper.text()).toContain('Security team')
    })

    it('formats created date', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ created_at: '2025-06-15T00:00:00Z' })])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Jun')
      expect(wrapper.text()).toContain('2025')
    })
  })

  describe('empty state', () => {
    it('renders empty state when no groups', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No groups yet')
    })

    it('shows create button in empty state for admin', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()

      const createBtn = wrapper.find('[data-testid="empty-create-group-btn"]')
      expect(createBtn.exists()).toBe(true)
    })
  })

  describe('empty state for a role that cannot create groups', () => {
    it.each(['member', 'viewer'])('does not tell a %s to create a group', async (role) => {
      setupAuthStore(role)
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No groups yet')
      expect(wrapper.text()).not.toContain('Create your first group')
    })
  })

  describe('RBAC: new group button visibility', () => {
    it('shows New Group button for admin users', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="new-group-btn"]')
      expect(btn.exists()).toBe(true)
    })

    it('shows New Group button for owner users', async () => {
      setupAuthStore('owner')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="new-group-btn"]')
      expect(btn.exists()).toBe(true)
    })

    it('hides New Group button for member users', async () => {
      setupAuthStore('member')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="new-group-btn"]')
      expect(btn.exists()).toBe(false)
    })

    it('hides New Group button for viewer users', async () => {
      setupAuthStore('viewer')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="new-group-btn"]')
      expect(btn.exists()).toBe(false)
    })
  })

  describe('accessibility', () => {
    it('has accessible labels on icon-only action buttons', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup()])
      await mountView()
      await flushPromises()

      const editBtn = findTestId('edit-group-btn')
      expect(editBtn).not.toBeNull()
      expect(editBtn!.getAttribute('aria-label')).toBe('Edit group')

      const membersBtn = findTestId('manage-members-btn')
      expect(membersBtn).not.toBeNull()
      expect(membersBtn!.getAttribute('aria-label')).toBe('Manage members')

      const deleteBtn = findTestId('delete-group-btn')
      expect(deleteBtn).not.toBeNull()
      expect(deleteBtn!.getAttribute('aria-label')).toBe('Delete group')
    })
  })

  describe('RBAC: action buttons visibility', () => {
    it('shows edit/delete/members buttons for admin users', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup()])
      await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="edit-group-btn"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="delete-group-btn"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="manage-members-btn"]').exists()).toBe(true)
    })

    it('hides edit/delete/members buttons for viewer users', async () => {
      setupAuthStore('viewer')
      mockGroupsSuccess([makeGroup()])
      await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="edit-group-btn"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="delete-group-btn"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="manage-members-btn"]').exists()).toBe(false)
    })
  })

  describe('create flow', () => {
    it('opens dialog when New Group is clicked', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="empty-create-group-btn"]').trigger('click')
      await flushPromises()

      const nameInput = findTestId('group-name-input')
      expect(nameInput).not.toBeNull()
    })

    it('adds group to list after creation', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()

      const newEntry = makeGroup({ id: 'grp-new', name: 'New Team' })

      // Open dialog
      await wrapper.find('[data-testid="empty-create-group-btn"]').trigger('click')
      await flushPromises()

      // Simulate the dialog emitting saved
      const dialog = wrapper.findComponent({ name: 'GroupDialog' })
      expect(dialog.exists()).toBe(true)
      dialog.vm.$emit('saved', newEntry)
      await flushPromises()

      expect(wrapper.text()).toContain('New Team')
    })
  })

  describe('keyboard focus', () => {
    const heading = () => wrapper.get('h1').element
    // The dialogs give focus back in timers, so the last of them must leave it there.
    const settled = () => new Promise((resolve) => setTimeout(resolve, 20))

    async function open(id: string) {
      findTestId(id)!.focus()
      await clickTestId(id)
      await flushPromises()
    }

    it('goes to the heading after the first group, whose button is gone', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()
      await open('empty-create-group-btn')
      await setInputValue('group-name-input', 'First')
      mockPOST.mockResolvedValue(ok(makeGroup({ name: 'First' })))
      await clickTestId('group-submit-btn')
      await vi.waitFor(() => expect(document.activeElement).toBe(heading()))
      await settled()
      expect(document.activeElement).toBe(heading())
    })

    it('goes to the heading after a deletion, whose button is gone', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()
      await open('delete-group-btn')
      mockDELETE.mockResolvedValue(ok(undefined))
      await clickTestId('confirm-delete-group-btn')
      await vi.waitFor(() => expect(document.activeElement).toBe(heading()))
      await settled()
      expect(document.activeElement).toBe(heading())
    })

    it.each([
      ['empty-create-group-btn', []],
      ['new-group-btn', []],
      ['edit-group-btn', [makeGroup()]],
      ['delete-group-btn', [makeGroup()]],
    ])('goes back to %s when the dialog is closed', async (opener, groups) => {
      setupAuthStore('admin')
      mockGroupsSuccess(groups)
      await mountView()
      await flushPromises()
      await open(opener)
      expect(document.activeElement).not.toBe(findTestId(opener))
      await pressEscape()
      await vi.waitFor(() => expect(document.activeElement).toBe(findTestId(opener)))
      await settled()
      expect(document.activeElement).toBe(findTestId(opener))
    })
  })

  describe('create before the list is on screen', () => {
    it.each(['are still loading', 'failed to load'])(
      'loads the list again when the rows %s',
      async (state) => {
        setupAuthStore('admin')
        const gets = holdOrgRequests(mockGET)
        await mountView()
        if (state === 'failed to load') {
          await gets.answer(GROUPS_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
        }
        const created = makeGroup({ name: 'New Team' })

        wrapper.findComponent({ name: 'GroupDialog' }).vm.$emit('saved', created)
        await flushPromises()
        if (state === 'are still loading') {
          await gets.answer(GROUPS_PATH, TEST_ORG_ID, ok({ items: [] }))
        }
        await gets.answer(GROUPS_PATH, TEST_ORG_ID, ok({ items: [created] }))

        expect(wrapper.findAll('tbody tr')).toHaveLength(1)
        expect(wrapper.text()).toContain('New Team')
      },
    )
  })

  it('loads the list again after a create without an answer', async () => {
    setupAuthStore('admin')
    mockGroupsSuccess([])
    await mountView()
    await flushPromises()
    mockGroupsSuccess([makeGroup({ name: 'New Team' })])
    wrapper.findComponent({ name: 'GroupDialog' }).vm.$emit('unconfirmed')
    await flushPromises()
    expect(wrapper.text()).toContain('New Team')
  })

  describe('while the groups load again', () => {
    async function mountAndReload(groups = [makeGroup({ name: 'Engineering' })]) {
      setupAuthStore('admin')
      mockGroupsSuccess(groups)
      await mountView()
      await flushPromises()
      const gets = holdOrgRequests(mockGET)
      const edit = findTestId('edit-group-btn')
      wrapper.findComponent({ name: 'GroupDialog' }).vm.$emit('unconfirmed')
      await flushPromises()
      return { gets, edit }
    }

    // Keyboard focus returns to the button when the dialog closes.
    it('keeps the rows, with the button that opened the dialog', async () => {
      const { gets, edit } = await mountAndReload()
      expect(findTestId('edit-group-btn')).toBe(edit)
      await gets.answer(GROUPS_PATH, TEST_ORG_ID, ok({ items: [makeGroup({ name: 'Renamed' })] }))
      expect(findTestId('edit-group-btn')).toBe(edit)
      expect(wrapper.text()).toContain('Renamed')
    })

    it('does not list a group again that was deleted before the answer', async () => {
      const { gets } = await mountAndReload()
      mockDeleteSuccess()
      await clickTestId('delete-group-btn')
      await flushPromises()
      await clickTestId('confirm-delete-group-btn')
      await flushPromises()
      await gets.answer(GROUPS_PATH, TEST_ORG_ID, ok({ items: [makeGroup({ name: 'Engineering' })] }))
      await gets.answer(GROUPS_PATH, TEST_ORG_ID, ok({ items: [] }))
      expect(wrapper.text()).not.toContain('Engineering')
      expect(wrapper.text()).toContain('No groups yet')
    })
  })

  describe('edit flow', () => {
    it('opens dialog pre-filled when edit is clicked', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ name: 'Engineering', description: 'Dev team' })])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="edit-group-btn"]').trigger('click')
      await flushPromises()

      const nameInput = findTestId('group-name-input') as HTMLInputElement
      expect(nameInput).not.toBeNull()
      expect(nameInput.value).toBe('Engineering')
    })

    it('updates group in list after edit', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ id: 'grp-1', name: 'Old Name' })])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="edit-group-btn"]').trigger('click')
      await flushPromises()

      const updatedEntry = makeGroup({ id: 'grp-1', name: 'Updated Name' })

      const dialog = wrapper.findComponent({ name: 'GroupDialog' })
      dialog.vm.$emit('saved', updatedEntry)
      await flushPromises()

      expect(wrapper.text()).toContain('Updated Name')
      expect(wrapper.text()).not.toContain('Old Name')
    })
  })

  describe('delete flow', () => {
    it('shows confirmation dialog when delete is clicked', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup()])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="delete-group-btn"]').trigger('click')
      await flushPromises()

      expect(bodyText()).toContain('Are you sure')
      expect(bodyText()).toContain('permanently delete')
    })

    it('calls DELETE on confirmation and removes from list', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([
        makeGroup({ id: 'g1', name: 'Keep' }),
        makeGroup({ id: 'g2', name: 'Delete Me' }),
      ])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteSuccess()

      // Click delete on second group
      const deleteBtns = wrapper.findAll('[data-testid="delete-group-btn"]')
      expect(deleteBtns.length).toBe(2)
      await deleteBtns[1]!.trigger('click')
      await flushPromises()

      // Confirm via portal button
      const confirmBtn = findTestId('confirm-delete-group-btn')
      expect(confirmBtn).not.toBeNull()
      confirmBtn!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups/{group_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, group_id: 'g2' } },
        }),
      )

      expect(wrapper.text()).toContain('Keep')
      expect(wrapper.text()).not.toContain('Delete Me')
    })
  })

  describe('delete error handling', () => {
    it('stays open until the delete ends, so a failure is seen', async () => {
      setupAuthStore('admin')
      const deletes = holdOrgRequests(mockDELETE)
      mockGroupsSuccess()
      await mountView()
      await flushPromises()
      await clickTestId('delete-group-btn')
      await flushPromises()
      await clickTestId('confirm-delete-group-btn')

      await pressEscape()
      await deletes.answer(
        '/orgs/{org_id}/groups/{group_id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )

      expect(bodyText()).toContain('Failed to delete group')
    })

    // The answer to an earlier try can be lost after the server deleted the group.
    it('removes a group that the server no longer has', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ name: 'Survivor' })])
      await mountView()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(404, undefined, 'not found'))
      await clickTestId('delete-group-btn')
      await flushPromises()
      await clickTestId('confirm-delete-group-btn')
      await flushPromises()

      expect(findTestId('confirm-delete-group-btn')).toBeNull()
      expect(wrapper.text()).not.toContain('Survivor')
    })

    it('keeps group in list and shows error when DELETE fails', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ id: 'g1', name: 'Survivor' })])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      await wrapper.find('[data-testid="delete-group-btn"]').trigger('click')
      await flushPromises()

      const confirmBtn = findTestId('confirm-delete-group-btn')
      confirmBtn!.click()
      await flushPromises()

      // Group should still be in the list
      expect(wrapper.text()).toContain('Survivor')
      // Error should appear in the dialog
      expect(bodyText()).toContain('Failed to delete group')
    })
  })

  describe('manage members flow', () => {
    it('opens members dialog when manage members is clicked', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ name: 'Engineering' })])
      await mountView()
      await flushPromises()

      // Mock the fetches that GroupMembersDialog will make when it opens
      mockGET.mockResolvedValueOnce({
        data: { items: [] },
        error: undefined,
      })
      mockGET.mockResolvedValueOnce({
        data: { items: [] },
        error: undefined,
      })

      await wrapper.find('[data-testid="manage-members-btn"]').trigger('click')
      await flushPromises()

      // The GroupMembersDialog should be open — check for its content
      expect(bodyText()).toContain('Engineering')
      expect(bodyText()).toContain('Members')
    })
  })

  describe('opening the members of one group twice', () => {
    it('keeps the later list when the earlier one arrives last', async () => {
      setupAuthStore('admin')
      const answers: ((result: unknown) => void)[] = []
      mockGET.mockImplementation((path) => {
        if (path === GROUPS_PATH) return Promise.resolve(ok({ items: [makeGroup()] }))
        if (path !== GROUP_MEMBERS_PATH) return Promise.resolve(ok({ items: [] }))
        return new Promise((resolve) => answers.push(resolve))
      })
      await mountView()
      await flushPromises()

      await clickTestId('manage-members-btn')
      await flushPromises()
      wrapper.findComponent({ name: 'GroupMembersDialog' }).vm.$emit('update:open', false)
      await flushPromises()
      await clickTestId('manage-members-btn')
      await flushPromises()

      answers[1]!(ok({ items: [makeMember({ email: 'later@example.com' })] }))
      await flushPromises()
      answers[0]!(problem(500, undefined, 'internal error'))
      await flushPromises()

      expect(bodyText()).toContain('later@example.com')
      expect(bodyText()).not.toContain('Failed to load group members')
    })
  })

  describe('opening the members of two groups in turn', () => {
    it("keeps the second group's members when the first group's arrive last", async () => {
      setupAuthStore('admin')
      const answers = new Map<string, (result: unknown) => void>()
      mockGET.mockImplementation((...args) => {
        const [path, options] = args as [string, { params: { path: { group_id: string } } }]
        if (path === GROUPS_PATH) {
          return Promise.resolve(ok({ items: [makeGroup({ id: 'g-1' }), makeGroup({ id: 'g-2' })] }))
        }
        if (path !== GROUP_MEMBERS_PATH) return Promise.resolve(ok({ items: [] }))
        return new Promise((resolve) => {
          answers.set(options.params.path.group_id, resolve)
        })
      })
      await mountView()
      await flushPromises()

      const manageButtons = wrapper.findAll('[data-testid="manage-members-btn"]')
      await manageButtons[0]!.trigger('click')
      await flushPromises()
      wrapper.findComponent({ name: 'GroupMembersDialog' }).vm.$emit('update:open', false)
      await flushPromises()
      await manageButtons[1]!.trigger('click')
      await flushPromises()

      answers.get('g-2')!(ok({ items: [makeMember({ email: 'second@example.com' })] }))
      await flushPromises()
      answers.get('g-1')!(ok({ items: [makeMember({ email: 'first@example.com' })] }))
      await flushPromises()

      expect(bodyText()).toContain('second@example.com')
      expect(bodyText()).not.toContain('first@example.com')
    })
  })

  describe('org switch while requests are open', () => {
    async function switchToOrgB() {
      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()
    }

    it("keeps the current org's groups when the previous org's list arrives last", async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(GROUPS_PATH, ORG_B_ID, ok({ items: [makeGroup({ name: 'Org B Group' })] }))
      await gets.answer(
        GROUPS_PATH,
        TEST_ORG_ID,
        ok({ items: [makeGroup({ name: 'Org A Group' })] }),
      )

      expect(wrapper.text()).toContain('Org B Group')
      expect(wrapper.text()).not.toContain('Org A Group')
    })

    it.each(['an error response', 'a thrown request'])(
      "keeps the current org's groups when the previous org's list ends in %s",
      async (outcome) => {
        setupAuthStore('admin')
        const gets = holdOrgRequests(mockGET)
        await mountView()
        await switchToOrgB()

        await gets.answer(
          GROUPS_PATH,
          ORG_B_ID,
          ok({ items: [makeGroup({ name: 'Org B Group' })] }),
        )
        if (outcome === 'a thrown request') {
          await gets.fail(GROUPS_PATH, TEST_ORG_ID)
        } else {
          await gets.answer(GROUPS_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
        }

        expect(wrapper.text()).toContain('Org B Group')
        expect(wrapper.text()).not.toContain('Failed to load groups')
      },
    )

    it("keeps loading until the current org's list arrives", async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(
        GROUPS_PATH,
        TEST_ORG_ID,
        ok({ items: [makeGroup({ name: 'Org A Group' })] }),
      )

      expect(wrapper.text()).toContain('Loading groups')
      expect(wrapper.text()).not.toContain('Org A Group')
    })

    it.each([
      ['delete-group-btn', 'confirm-delete-group-btn'],
      ['edit-group-btn', 'group-submit-btn'],
    ])('closes the dialog %s opened, so it cannot act in the other org', async (open, confirm) => {
      setupAuthStore('admin')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()
      await clickTestId(open)
      await flushPromises()
      expect(findTestId(confirm)).not.toBeNull()

      mockGroupsSuccess([])
      await switchToOrgB()

      expect(findTestId(confirm)).toBeNull()
    })

    it("closes the members dialog, so it cannot change the other org's groups", async () => {
      setupAuthStore('admin')
      mockGET.mockImplementation((...args) =>
        Promise.resolve(ok({ items: args[0] === GROUPS_PATH ? [makeGroup()] : [makeMember()] })),
      )
      await mountView()
      await flushPromises()
      await clickTestId('manage-members-btn')
      await flushPromises()
      expect(findTestId('remove-group-member-btn')).not.toBeNull()

      await switchToOrgB()

      expect(findTestId('remove-group-member-btn')).toBeNull()
    })

    it("deletes in the row's own org when the switch has not reached the view", async () => {
      setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ id: 'g-a' })])
      await mountView()
      await flushPromises()
      await clickTestId('delete-group-btn')
      await flushPromises()
      mockDeleteSuccess()
      mockGroupsSuccess([])

      useAuthStore().activeOrgId = ORG_B_ID
      findTestId('confirm-delete-group-btn')!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledExactlyOnceWith(
        '/orgs/{org_id}/groups/{group_id}',
        expect.objectContaining({ params: { path: { org_id: TEST_ORG_ID, group_id: 'g-a' } } }),
      )
    })

    it("can delete in the current org while the previous org's request is open", async () => {
      setupAuthStore('admin')
      holdOrgRequests(mockDELETE)
      mockGroupsSuccess([makeGroup({ id: 'g-a' })])
      await mountView()
      await flushPromises()
      await clickTestId('delete-group-btn')
      await flushPromises()
      await clickTestId('confirm-delete-group-btn')

      mockGroupsSuccess([makeGroup({ id: 'g-b' })])
      await switchToOrgB()
      await clickTestId('delete-group-btn')
      await flushPromises()
      await clickTestId('confirm-delete-group-btn')

      expect(mockDELETE).toHaveBeenLastCalledWith(
        '/orgs/{org_id}/groups/{group_id}',
        expect.objectContaining({ params: { path: { org_id: ORG_B_ID, group_id: 'g-b' } } }),
      )
    })

    it('does not list a group whose create finished in the previous org', async () => {
      setupAuthStore('admin')
      const posts = holdOrgRequests(mockPOST)
      mockGroupsSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('new-group-btn')
      await flushPromises()
      await setInputValue('group-name-input', 'Org A Group')
      await flushPromises()
      await clickTestId('group-submit-btn')

      mockGroupsSuccess([makeGroup({ name: 'Org B Group' })])
      await switchToOrgB()
      await posts.answer(GROUPS_PATH, TEST_ORG_ID, ok(makeGroup({ name: 'Org A Group' })))

      expect(wrapper.text()).toContain('Org B Group')
      expect(wrapper.text()).not.toContain('Org A Group')
    })
  })

  describe('org switch re-fetch', () => {
    it('re-fetches groups when activeOrgId changes', async () => {
      const auth = setupAuthStore('admin')
      mockGroupsSuccess([makeGroup({ name: 'Org A Group' })])
      await mountView()
      await flushPromises()

      mockGET.mockClear()
      mockGroupsSuccess([makeGroup({ name: 'Org B Group' })])

      auth.activeOrgId = ORG_B_ID
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups',
        expect.objectContaining({
          params: { path: { org_id: ORG_B_ID } },
        }),
      )
    })
  })

  describe('API integration', () => {
    it('fetches groups with correct URL and options', async () => {
      setupAuthStore('admin')
      mockGroupsSuccess()
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID } },
        }),
      )
    })
  })
})
