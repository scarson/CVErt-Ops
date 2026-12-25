// ABOUTME: Tests for the group members management dialog component.
// ABOUTME: Covers member listing, adding members, removing members, loading state, and API calls.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import GroupMembersDialog from '@/components/settings/GroupMembersDialog.vue'
import { bodyText, cleanupPortals } from '@/__tests__/dom'
import { holdOrgRequests } from '@/__tests__/requests'
import { makeMember as makeOrgMember, ok, problem } from '@/__tests__/fixtures'
import type { components } from '@/lib/api/schema'

type GroupMemberEntry = components['schemas']['GroupMemberEntry']

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ params: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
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
const TEST_GROUP_ID = 'grp-001'

function makeGroupMember(overrides: Partial<GroupMemberEntry> = {}): GroupMemberEntry {
  return {
    user_id: 'user-001',
    email: 'alice@example.com',
    display_name: 'Alice Smith',
    joined_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

function mockGroupMembersSuccess(members = [makeGroupMember()]) {
  mockGET.mockResolvedValueOnce({
    data: { items: members },
    error: undefined,
  })
}

function mockOrgMembersSuccess(members = [makeOrgMember()]) {
  mockGET.mockResolvedValueOnce({
    data: { items: members },
    error: undefined,
  })
}

function mockAddMemberSuccess() {
  mockPOST.mockResolvedValueOnce(ok(undefined))
}

function mockRemoveMemberSuccess() {
  mockDELETE.mockResolvedValueOnce(ok(undefined))
}

// Dialog content renders inside a portal (teleported to body).
function findAllTestId(id: string): NodeListOf<HTMLElement> {
  return document.querySelectorAll(`[data-testid="${id}"]`)
}

let wrapper: VueWrapper

async function mountDialog(props: { open?: boolean; groupId?: string; groupName?: string } = {}) {
  wrapper = mount(GroupMembersDialog, {
    props: {
      open: true,
      groupId: TEST_GROUP_ID,
      groupName: 'Engineering',
      ...props,
    },
    attachTo: document.body,
  })
  return wrapper
}

describe('GroupMembersDialog', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockGET.mockReset()
    mockPOST.mockReset()
    mockDELETE.mockReset()

    const auth = useAuthStore()
    auth.activeOrgId = TEST_ORG_ID
  })

  afterEach(() => {
    wrapper?.unmount()
    cleanupPortals()
  })

  describe('loading state', () => {
    it('shows loading indicator while fetching members', async () => {
      mockGET.mockImplementation(() => new Promise(() => {}))
      await mountDialog()
      await flushPromises()

      expect(bodyText()).toContain('Loading')
    })
  })

  describe('error state', () => {
    it('shows error when fetching group members fails (network)', async () => {
      mockGET.mockRejectedValueOnce(new Error('Network error'))
      await mountDialog()
      await flushPromises()

      expect(bodyText()).toContain('Failed to load')
    })

    it('shows error when group members API returns error', async () => {
      mockGET.mockResolvedValueOnce({
        data: undefined,
        error: { status: 500, detail: 'Server error' },
      })
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      expect(bodyText()).toContain('Failed to load')
    })
  })

  describe('rendering members', () => {
    it('renders group members list', async () => {
      mockGroupMembersSuccess([
        makeGroupMember({ user_id: 'u1', display_name: 'Alice', email: 'alice@example.com' }),
        makeGroupMember({ user_id: 'u2', display_name: 'Bob', email: 'bob@example.com' }),
      ])
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      expect(bodyText()).toContain('Alice')
      expect(bodyText()).toContain('alice@example.com')
      expect(bodyText()).toContain('Bob')
      expect(bodyText()).toContain('bob@example.com')
    })

    it('shows group name in dialog title', async () => {
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([])
      await mountDialog({ groupName: 'Security Team' })
      await flushPromises()

      expect(bodyText()).toContain('Security Team')
    })
  })

  describe('accessibility', () => {
    it('has accessible labels on remove member button', async () => {
      mockGroupMembersSuccess([makeGroupMember({ user_id: 'u1' })])
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      const removeBtns = findAllTestId('remove-group-member-btn')
      expect(removeBtns.length).toBe(1)
      expect(removeBtns[0]!.getAttribute('aria-label')).toBe('Remove member')
    })
  })

  describe('remove member', () => {
    it('shows remove button for each member', async () => {
      mockGroupMembersSuccess([
        makeGroupMember({ user_id: 'u1' }),
        makeGroupMember({ user_id: 'u2' }),
      ])
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      const removeBtns = findAllTestId('remove-group-member-btn')
      expect(removeBtns.length).toBe(2)
    })

    it('calls DELETE and removes member from list', async () => {
      mockGroupMembersSuccess([
        makeGroupMember({ user_id: 'u1', display_name: 'Alice', email: 'alice@example.com' }),
        makeGroupMember({ user_id: 'u2', display_name: 'Bob', email: 'bob@example.com' }),
      ])
      mockOrgMembersSuccess([
        makeOrgMember({ user_id: 'u1', email: 'alice@example.com' }),
        makeOrgMember({ user_id: 'u2', email: 'bob@example.com' }),
      ])
      await mountDialog()
      await flushPromises()

      mockDELETE.mockReset()
      mockRemoveMemberSuccess()

      // Remove the second member (Bob)
      const removeBtns = findAllTestId('remove-group-member-btn')
      removeBtns[1]!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups/{group_id}/members/{user_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, group_id: TEST_GROUP_ID, user_id: 'u2' } },
        }),
      )

      expect(bodyText()).toContain('alice@example.com')
      expect(bodyText()).not.toContain('bob@example.com')
    })
  })

  describe('add member', () => {
    it('shows available org members not already in group', async () => {
      mockGroupMembersSuccess([makeGroupMember({ user_id: 'u1', email: 'alice@example.com' })])
      mockOrgMembersSuccess([
        makeOrgMember({ user_id: 'u1', email: 'alice@example.com' }),
        makeOrgMember({ user_id: 'u2', email: 'bob@example.com', display_name: 'Bob' }),
        makeOrgMember({ user_id: 'u3', email: 'carol@example.com', display_name: 'Carol' }),
      ])
      await mountDialog()
      await flushPromises()

      // Access the component's computed property for available members
      const vm = wrapper.vm as any
      const available = vm.availableMembers
      expect(available.length).toBe(2)
      expect(available.map((m: any) => m.email)).toEqual(['bob@example.com', 'carol@example.com'])
    })

    it('calls POST to add a member and updates the list', async () => {
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([
        makeOrgMember({ user_id: 'u1', email: 'alice@example.com', display_name: 'Alice' }),
      ])
      await mountDialog()
      await flushPromises()

      mockPOST.mockReset()
      mockAddMemberSuccess()

      // Use the exposed addMember method since reka-ui Select is hard to trigger in JSDOM
      const vm = wrapper.vm as any
      await vm.addMember('u1')
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups/{group_id}/members',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, group_id: TEST_GROUP_ID } },
          body: { user_id: 'u1' },
        }),
      )

      // Member should now appear in the members list
      expect(bodyText()).toContain('alice@example.com')
    })
  })

  // The members are loaded again, so that the list shows what the request did.
  describe('a request without an answer', () => {
    const alice = { user_id: 'u1', email: 'alice@example.com', display_name: 'Alice' }

    it('says that the member may have been added, and lists who is in the group', async () => {
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([makeOrgMember(alice)])
      await mountDialog()
      await flushPromises()
      mockPOST.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
      mockGroupMembersSuccess([makeGroupMember(alice)])
      mockOrgMembersSuccess([makeOrgMember(alice)])
      await (wrapper.vm as any).addMember('u1')
      await flushPromises()

      expect(document.querySelector('[role="alert"]')!.textContent).toBe(
        'No answer came back, so the member may have been added all the same. The list below was loaded again.',
      )
      expect(findAllTestId('remove-group-member-btn')).toHaveLength(1)
    })

    it('says that the member may have been removed, and lists who is in the group', async () => {
      mockGroupMembersSuccess([makeGroupMember(alice)])
      mockOrgMembersSuccess([makeOrgMember(alice)])
      await mountDialog()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(503, undefined, 'Please try again.'))
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([makeOrgMember(alice)])
      findAllTestId('remove-group-member-btn')[0]!.click()
      await flushPromises()

      expect(document.querySelector('[role="alert"]')!.textContent).toBe(
        'No answer came back, so the member may have been removed all the same. The list below was loaded again.',
      )
      expect(findAllTestId('remove-group-member-btn')).toHaveLength(0)
    })

    describe('beside another change', () => {
      const MEMBERS = '/orgs/{org_id}/groups/{group_id}/members'
      const ORG_MEMBERS = '/orgs/{org_id}/members'
      const bob = { user_id: 'u2', email: 'bob@example.com', display_name: 'Bob' }
      const everyone = ok({ items: [makeOrgMember(alice), makeOrgMember(bob)] })
      const noAnswer = problem(504, undefined, 'Please try again.')
      const listed = () => bodyText().match(/(alice|bob)@example\.com/g) ?? []

      it('lists a member once whose answer comes after the list', async () => {
        const gets = holdOrgRequests(mockGET)
        const posts = holdOrgRequests(mockPOST)
        await mountDialog()
        await gets.answer(MEMBERS, TEST_ORG_ID, ok({ items: [] }))
        await gets.answer(ORG_MEMBERS, TEST_ORG_ID, everyone)
        void (wrapper.vm as any).addMember('u1')
        void (wrapper.vm as any).addMember('u2')
        await posts.answer(MEMBERS, TEST_ORG_ID, noAnswer)
        await gets.answer(MEMBERS, TEST_ORG_ID, ok({ items: [makeGroupMember(alice), makeGroupMember(bob)] }))
        await gets.answer(ORG_MEMBERS, TEST_ORG_ID, everyone)
        await posts.answer(MEMBERS, TEST_ORG_ID, ok(undefined))

        expect(listed()).toEqual(['alice@example.com', 'bob@example.com'])
      })

      it('does not list a member again who was removed before the list came', async () => {
        const gets = holdOrgRequests(mockGET)
        const deletes = holdOrgRequests(mockDELETE)
        await mountDialog()
        const both = ok({ items: [makeGroupMember(alice), makeGroupMember(bob)] })
        await gets.answer(MEMBERS, TEST_ORG_ID, both)
        await gets.answer(ORG_MEMBERS, TEST_ORG_ID, everyone)
        const buttons = findAllTestId('remove-group-member-btn')
        buttons[0]!.click()
        buttons[1]!.click()
        await deletes.answer(`${MEMBERS}/{user_id}`, TEST_ORG_ID, noAnswer)
        await deletes.answer(`${MEMBERS}/{user_id}`, TEST_ORG_ID, ok(undefined))
        await gets.answer(MEMBERS, TEST_ORG_ID, ok({ items: [makeGroupMember(bob)] }))
        await gets.answer(ORG_MEMBERS, TEST_ORG_ID, everyone)
        await gets.answer(MEMBERS, TEST_ORG_ID, ok({ items: [] }))
        await gets.answer(ORG_MEMBERS, TEST_ORG_ID, everyone)

        expect(listed()).toEqual([])
        expect(bodyText()).toContain('No members in this group yet.')
      })

      it('keeps the members of the group on screen when those of an earlier one arrive late', async () => {
        let answerFirst!: (result: unknown) => void
        mockGET.mockReturnValueOnce(new Promise((resolve) => (answerFirst = resolve)))
        mockOrgMembersSuccess([makeOrgMember(alice), makeOrgMember(bob)])
        await mountDialog()
        await wrapper.setProps({ open: false })
        mockGroupMembersSuccess([makeGroupMember(bob)])
        mockOrgMembersSuccess([makeOrgMember(alice), makeOrgMember(bob)])
        await wrapper.setProps({ open: true, groupId: 'grp-002', groupName: 'Operations' })
        await flushPromises()
        answerFirst(ok({ items: [makeGroupMember(alice)] }))
        await flushPromises()

        expect(listed()).toEqual(['bob@example.com'])
      })
    })

    it('keeps the list after a refusal, and loads nothing', async () => {
      mockGroupMembersSuccess([makeGroupMember(alice)])
      mockOrgMembersSuccess([makeOrgMember(alice)])
      await mountDialog()
      await flushPromises()
      mockGET.mockClear()
      mockDELETE.mockResolvedValueOnce(problem(403, undefined, 'insufficient role'))
      findAllTestId('remove-group-member-btn')[0]!.click()
      await flushPromises()

      expect(document.querySelector('[role="alert"]')!.textContent).toBe('Failed to remove member. Please try again.')
      expect(mockGET).not.toHaveBeenCalled()
    })
  })

  describe('API integration', () => {
    it('fetches group members with correct URL', async () => {
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups/{group_id}/members',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, group_id: TEST_GROUP_ID } },
        }),
      )
    })

    it('fetches org members with correct URL', async () => {
      mockGroupMembersSuccess([])
      mockOrgMembersSuccess([])
      await mountDialog()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/members',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID } },
        }),
      )
    })
  })
})
