// ABOUTME: Tests for the members management page view.
// ABOUTME: Covers member listing, role changes, removal, invitations, and RBAC visibility.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import InviteMemberDialog from '@/components/settings/InviteMemberDialog.vue'
import MembersView from '@/views/MembersView.vue'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  loseFocus,
  pressEscape,
  setInputValue,
  stubPointerCapture,
} from '@/__tests__/dom'
import { makeInvitation, makeMailedInvitation, makeMember, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ params: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'
const ORG_B_ID = '00000000-0000-0000-0000-000000000002'
const MEMBERS_PATH = '/orgs/{org_id}/members'
const INVITATIONS_PATH = '/orgs/{org_id}/invitations'
const TEST_USER_ID = '00000000-0000-0000-0000-000000000099'

function mockMembersSuccess(members = [makeMember()]) {
  mockGET.mockResolvedValueOnce({
    data: { items: members },
    error: undefined,
  })
}

function mockInvitationsSuccess(invitations = [makeInvitation()]) {
  mockGET.mockResolvedValueOnce({
    data: { items: invitations },
    error: undefined,
  })
}

function mockMembersError() {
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

function mockPatchSuccess(userId: string, role: string) {
  mockPATCH.mockResolvedValueOnce({
    data: { user_id: userId, role, active: true, scim_exempt: false },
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

// Open a reka-ui Select trigger and return the rendered option texts.
// JSDOM lacks pointer capture APIs that reka-ui needs, so we polyfill them.
async function openRoleSelectAndGetOptions(): Promise<string[]> {
  const trigger = findTestId('role-select-trigger')
  if (!trigger) throw new Error('role-select-trigger not found')
  if (!trigger.hasPointerCapture) stubPointerCapture(trigger)
  trigger.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, cancelable: true, button: 0, pointerId: 1 }),
  )
  await flushPromises()
  const options = document.querySelectorAll('[role="option"]')
  return Array.from(options).map((el) => el.textContent?.trim() ?? '')
}

let wrapper: VueWrapper

async function mountView() {
  wrapper = mount(MembersView, {
    attachTo: document.body,
  })
  return wrapper
}

describe('MembersView', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockGET.mockReset()
    mockPOST.mockReset()
    mockPATCH.mockReset()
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
      mockMembersError()
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load members')
    })
  })

  describe('rendering with data', () => {
    it('renders page title and subtitle', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Members')
      expect(wrapper.text()).toContain('Manage team members and roles')
    })

    it('renders members table with data', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({
          user_id: 'u1',
          email: 'alice@example.com',
          display_name: 'Alice',
          role: 'admin',
        }),
        makeMember({
          user_id: 'u2',
          email: 'bob@example.com',
          display_name: 'Bob',
          role: 'member',
        }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('alice@example.com')
      expect(wrapper.text()).toContain('bob@example.com')
      expect(wrapper.text()).toContain('Alice')
      expect(wrapper.text()).toContain('Bob')
    })

    it('shows role badges for each member', async () => {
      // Use viewer role so all members display as badges (not Select dropdowns)
      setupAuthStore('viewer')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'owner' }),
        makeMember({ user_id: 'u2', role: 'admin' }),
        makeMember({ user_id: 'u3', role: 'member' }),
        makeMember({ user_id: 'u4', role: 'viewer' }),
      ])
      await mountView()
      await flushPromises()

      const badges = wrapper.findAll('[data-testid="member-role-badge"]')
      expect(badges.map((b) => b.text())).toEqual(['owner', 'admin', 'member', 'viewer'])
    })

    it('formats joined date', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ joined_at: '2025-01-15T00:00:00Z' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Jan')
      expect(wrapper.text()).toContain('2025')
    })
  })

  describe('RBAC: invite button visibility', () => {
    it('shows invite button for admin users', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="invite-member-btn"]')
      expect(btn.exists()).toBe(true)
    })

    it('shows invite button for owner users', async () => {
      setupAuthStore('owner')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="invite-member-btn"]')
      expect(btn.exists()).toBe(true)
    })

    it('hides invite button for member users', async () => {
      setupAuthStore('member')
      mockMembersSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="invite-member-btn"]')
      expect(btn.exists()).toBe(false)
    })

    it('hides invite button for viewer users', async () => {
      setupAuthStore('viewer')
      mockMembersSuccess()
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="invite-member-btn"]')
      expect(btn.exists()).toBe(false)
    })
  })

  describe('accessibility', () => {
    it('has accessible labels on remove member button', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'member', email: 'member@example.com' }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const removeBtn = findTestId('remove-member-btn')
      expect(removeBtn).not.toBeNull()
      expect(removeBtn!.getAttribute('aria-label')).toBe('Remove member')
    })

    it('has accessible labels on cancel invitation button', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([makeInvitation()])
      await mountView()
      await flushPromises()

      const cancelBtn = findTestId('cancel-invitation-btn')
      expect(cancelBtn).not.toBeNull()
      expect(cancelBtn!.getAttribute('aria-label')).toBe('Cancel invitation')
    })
  })

  describe('RBAC: remove button visibility', () => {
    it('shows remove button for admin on non-owner members', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'member', email: 'member@example.com' }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="remove-member-btn"]')
      expect(btn.exists()).toBe(true)
    })

    it('hides remove button on owner members', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'owner', email: 'owner@example.com' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="remove-member-btn"]')
      expect(btn.exists()).toBe(false)
    })

    it('hides remove button for non-admin users', async () => {
      setupAuthStore('member')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'member', email: 'other@example.com' }),
      ])
      await mountView()
      await flushPromises()

      const btn = wrapper.find('[data-testid="remove-member-btn"]')
      expect(btn.exists()).toBe(false)
    })
  })

  describe('remove member flow', () => {
    it('shows confirmation dialog when remove is clicked', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'member' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="remove-member-btn"]').trigger('click')
      await flushPromises()

      expect(bodyText()).toContain('Remove member')
      expect(bodyText()).toContain('lose access')
    })

    it('moves keyboard focus to the heading, since the button is gone', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      wrapper = mount(MembersView, { attachTo: document.body })
      await flushPromises()
      findTestId('remove-member-btn')!.focus()
      await clickTestId('remove-member-btn')
      await flushPromises()
      mockDeleteSuccess()
      await clickTestId('confirm-remove-btn')
      await vi.waitFor(() => expect(document.activeElement).toBe(wrapper.get('h1').element))
      // The dialog gives focus back in a timer, which must leave it there.
      await new Promise((resolve) => setTimeout(resolve, 20))
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    describe('of the user', () => {
      async function removeSelf(answer: unknown) {
        const auth = setupAuthStore('admin')
        auth.setActiveOrg(TEST_ORG_ID)
        mockMembersSuccess([makeMember({ user_id: TEST_USER_ID, role: 'admin' })])
        mockInvitationsSuccess([])
        await mountView()
        await flushPromises()
        await clickTestId('remove-member-btn')
        await flushPromises()
        expect(bodyText()).toContain('You will lose access to this organization.')
        mockDELETE.mockResolvedValueOnce(answer)
        await clickTestId('confirm-remove-btn')
        await flushPromises()
        return auth
      }

      it('leaves the organization and its pages', async () => {
        const auth = await removeSelf(ok(undefined))
        expect(auth.user!.orgs!.map((org) => org.org_id)).toEqual([ORG_B_ID])
        expect(auth.activeOrgId).toBeNull()
        expect(localStorage.getItem('activeOrgId')).toBeNull()
        expect(mockPush.mock.calls).toEqual([['/cves']])
      })

      it('leaves the page of another organization alone that is on screen by then', async () => {
        const auth = setupAuthStore('admin')
        const deletes = holdOrgRequests(mockDELETE)
        mockMembersSuccess([makeMember({ user_id: TEST_USER_ID, role: 'admin' })])
        mockInvitationsSuccess([])
        await mountView()
        await flushPromises()
        await clickTestId('remove-member-btn')
        await flushPromises()
        await clickTestId('confirm-remove-btn')
        mockMembersSuccess()
        mockInvitationsSuccess([])
        auth.setActiveOrg(ORG_B_ID)
        await flushPromises()
        await deletes.answer('/orgs/{org_id}/members/{user_id}', TEST_ORG_ID, ok(undefined))
        expect(auth.user!.orgs!.map((org) => org.org_id)).toEqual([ORG_B_ID])
        expect(auth.activeOrgId).toBe(ORG_B_ID)
        expect(mockPush).not.toHaveBeenCalled()
      })

      it('changes nothing when it is refused', async () => {
        const auth = await removeSelf(problem(403, undefined, 'forbidden'))
        expect(auth.user!.orgs).toHaveLength(2)
        expect(auth.activeOrgId).toBe(TEST_ORG_ID)
        expect(mockPush).not.toHaveBeenCalled()
        expect(document.querySelector('[role="alert"]')!.textContent).toBe('You do not have permission to do this.')
      })
    })

    it('calls DELETE on confirmation and removes from list', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({
          user_id: 'u1',
          email: 'keep@example.com',
          display_name: 'Keep',
          role: 'member',
        }),
        makeMember({
          user_id: 'u2',
          email: 'remove@example.com',
          display_name: 'Remove',
          role: 'member',
        }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteSuccess()

      // Click remove on second member
      const removeBtns = wrapper.findAll('[data-testid="remove-member-btn"]')
      expect(removeBtns.length).toBe(2)
      await removeBtns[1]!.trigger('click')
      await flushPromises()

      // Confirm via portal button
      const confirmBtn = findTestId('confirm-remove-btn')
      expect(confirmBtn).not.toBeNull()
      confirmBtn!.click()
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/members/{user_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, user_id: 'u2' } },
        }),
      )

      expect(wrapper.text()).toContain('keep@example.com')
      expect(wrapper.text()).not.toContain('remove@example.com')
    })
  })

  describe('role change', () => {
    it('admin role Select dropdown includes admin, member, and viewer options', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'member', email: 'target@example.com' }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const optionTexts = await openRoleSelectAndGetOptions()
      expect(optionTexts).toEqual(['Admin', 'Member', 'Viewer'])
    })

    it('role Select trigger displays the member current role', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'viewer', email: 'target@example.com' }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const trigger = findTestId('role-select-trigger')
      expect(trigger).not.toBeNull()
      expect(trigger!.textContent?.trim()).toContain('Viewer')
    })

    it('shows role select for admin on non-owner members', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'member' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const roleSelect = wrapper.find('[data-testid="role-select-trigger"]')
      expect(roleSelect.exists()).toBe(true)
    })

    it('shows plain text role for owner members (not changeable)', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'owner' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const roleSelect = wrapper.find('[data-testid="role-select-trigger"]')
      expect(roleSelect.exists()).toBe(false)

      const badge = wrapper.find('[data-testid="member-role-badge"]')
      expect(badge.exists()).toBe(true)
      expect(badge.text()).toContain('owner')
    })

    it('calls PATCH when role is changed', async () => {
      setupAuthStore('owner')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'member' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      mockPATCH.mockReset()
      mockPatchSuccess('u1', 'viewer')

      // Use exposed changeRole method since reka-ui Select is hard to trigger in JSDOM.
      const view = wrapper.vm as any
      await view.changeRole('u1', 'viewer')
      await flushPromises()

      expect(mockPATCH).toHaveBeenCalledWith(
        '/orgs/{org_id}/members/{user_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, user_id: 'u1' } },
          body: { role: 'viewer' },
        }),
      )
    })

    describe("of the user's own", () => {
      async function mountAsAdmin() {
        const auth = setupAuthStore('admin')
        mockMembersSuccess([makeMember({ user_id: TEST_USER_ID, role: 'admin' }), makeMember({ user_id: 'u1' })])
        mockInvitationsSuccess()
        wrapper = mount(MembersView, { attachTo: document.body })
        await flushPromises()
        return auth
      }
      const ADMIN_CONTROLS = ['invite-member-btn', 'role-select-trigger', 'remove-member-btn', 'cancel-invitation-btn']
      const shown = () => ADMIN_CONTROLS.filter((id) => findTestId(id) !== null)

      it('takes the controls away that a lower role does not have', async () => {
        const auth = await mountAsAdmin()
        expect(shown()).toEqual(ADMIN_CONTROLS)
        findTestId('role-select-trigger')!.focus()
        mockPatchSuccess(TEST_USER_ID, 'member')
        await (wrapper.vm as any).changeRole(TEST_USER_ID, 'member')
        await flushPromises()

        expect(shown()).toEqual([])
        expect(wrapper.text()).not.toContain('Pending Invitations')
        expect(auth.user!.orgs!.map((org) => org.role)).toEqual(['member', 'admin'])
        expect(document.activeElement).toBe(wrapper.get('h1').element)
      })

      it('is changed also when another organization is on screen by then', async () => {
        const auth = await mountAsAdmin()
        let answer!: (result: unknown) => void
        mockPATCH.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
        const change = (wrapper.vm as any).changeRole(TEST_USER_ID, 'viewer')
        mockMembersSuccess()
        mockInvitationsSuccess([])
        auth.activeOrgId = ORG_B_ID
        await flushPromises()
        answer(ok({ user_id: TEST_USER_ID, role: 'viewer', active: true, scim_exempt: false }))
        await change

        expect(auth.user!.orgs!.map((org) => org.role)).toEqual(['viewer', 'admin'])
        expect(findTestId('invite-member-btn')).not.toBeNull()
      })

      it('stays when the change is of another member, or is refused', async () => {
        await mountAsAdmin()
        mockPatchSuccess('u1', 'viewer')
        await (wrapper.vm as any).changeRole('u1', 'viewer')
        mockPATCH.mockResolvedValueOnce(problem(403, undefined, 'forbidden'))
        await (wrapper.vm as any).changeRole(TEST_USER_ID, 'member')
        await flushPromises()
        expect(shown()).toEqual(ADMIN_CONTROLS)
      })
    })

    describe('without an answer', () => {
      const lost = problem(503, undefined, 'Could not reach the server. Check your connection and try again.')
      const MAYBE = 'No answer came back, so the changes may have been saved all the same. You can save them again.'
      const alerts = () => wrapper.findAll('[role="alert"]').map((alert) => alert.text())
      const members = (own: string, other: string) => [
        makeMember({ user_id: TEST_USER_ID, role: own }),
        makeMember({ user_id: 'u1', role: other }),
      ]

      async function loseAnswer(userId: string, role: string, stored: ReturnType<typeof members>) {
        const auth = setupAuthStore('admin')
        mockMembersSuccess(members('admin', 'member'))
        mockInvitationsSuccess()
        await mountView()
        await flushPromises()
        mockPATCH.mockResolvedValueOnce(lost)
        mockMembersSuccess(stored)
        mockInvitationsSuccess()
        const change = (wrapper.vm as any).changeRole(userId, role)
        loseFocus()
        await change
        await flushPromises()
        return auth
      }

      it('says so and shows the role that is stored', async () => {
        await loseAnswer('u1', 'viewer', members('admin', 'member'))
        expect(alerts()).toEqual([MAYBE])
        expect(findTestId('role-select-trigger')).not.toBeNull()
        expect(document.activeElement).toBe(wrapper.get('h1').element)
      })

      it('says nothing when the role turns out to be saved', async () => {
        await loseAnswer('u1', 'viewer', members('admin', 'viewer'))
        expect(alerts()).toEqual([])
        expect(wrapper.text()).toContain('Viewer')
      })

      it("takes the controls away when the user's own turns out to be saved", async () => {
        const auth = await loseAnswer(TEST_USER_ID, 'viewer', members('viewer', 'member'))
        expect(alerts()).toEqual([])
        expect(auth.user!.orgs!.map((org) => org.role)).toEqual(['viewer', 'admin'])
        expect(findTestId('invite-member-btn')).toBeNull()
        expect(wrapper.text()).not.toContain('Pending Invitations')
      })
    })

    it('shows plain text role badge for non-admin users', async () => {
      setupAuthStore('viewer')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'member' })])
      await mountView()
      await flushPromises()

      const roleSelect = wrapper.find('[data-testid="role-select-trigger"]')
      expect(roleSelect.exists()).toBe(false)

      const badge = wrapper.find('[data-testid="member-role-badge"]')
      expect(badge.exists()).toBe(true)
    })
  })

  describe('pending invitations', () => {
    it('renders pending invitations section when invitations exist', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([makeInvitation()])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Pending Invitations')
      expect(wrapper.text()).toContain('pending@example.com')
    })

    describe('that do not load', () => {
      const failures: [string, () => Promise<unknown>, string][] = [
        ['for a reason', async () => problem(429, undefined, 'Too many requests. Try again in 9 seconds.'), 'Too many requests. Try again in 9 seconds.'],
        ['without an answer', () => Promise.reject(new Error('x')), 'Failed to load invitations. Please try again.'],
      ]

      it.each(failures)('are reported beside the members, and load again on request: %s', async (_what, answer, text) => {
        setupAuthStore('admin')
        mockMembersSuccess([makeMember({ email: 'alice@example.com' })])
        mockGET.mockImplementationOnce(answer)
        wrapper = mount(MembersView, { attachTo: document.body })
        await flushPromises()
        expect(wrapper.text()).toContain('alice@example.com')
        expect(wrapper.text()).toContain('Pending Invitations')
        expect(wrapper.get('[role="alert"]').text()).toBe(text)

        mockGET.mockClear()
        mockInvitationsSuccess([makeInvitation({ email: 'bob@example.com' })])
        await clickTestId('retry')
        await flushPromises()
        expect(mockGET.mock.calls.map((c) => c[0])).toEqual([INVITATIONS_PATH])
        expect(wrapper.text()).toContain('bob@example.com')
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      })

      it('are not mentioned in an organization where the user may not see them', async () => {
        const auth = setupAuthStore('admin')
        auth.user!.orgs[1]!.role = 'viewer'
        mockMembersSuccess()
        mockGET.mockImplementationOnce(failures[0]![1])
        wrapper = mount(MembersView, { attachTo: document.body })
        await flushPromises()
        mockMembersSuccess()
        auth.activeOrgId = ORG_B_ID
        await flushPromises()
        expect(wrapper.text()).not.toContain('Pending Invitations')
      })

      it('are loaded again after an invitation, which the failed list would not show', async () => {
        setupAuthStore('admin')
        mockMembersSuccess()
        mockGET.mockImplementationOnce(failures[0]![1])
        wrapper = mount(MembersView, { attachTo: document.body })
        await flushPromises()
        mockMembersSuccess()
        mockInvitationsSuccess([makeInvitation({ email: 'bob@example.com' }), makeInvitation({ id: 'inv-2', email: 'carol@example.com' })])
        wrapper.getComponent(InviteMemberDialog).vm.$emit('invited', makeInvitation({ id: 'inv-2', email: 'carol@example.com' }))
        await flushPromises()
        expect(wrapper.text()).toContain('bob@example.com')
        expect(wrapper.text().split('carol@example.com')).toHaveLength(2)
      })
    })

    it('are loaded again after an invitation without an answer', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()
      mockMembersSuccess()
      mockInvitationsSuccess([makeInvitation({ email: 'carol@example.com' })])
      wrapper.findComponent({ name: 'InviteMemberDialog' }).vm.$emit('unconfirmed')
      await flushPromises()
      expect(wrapper.text()).toContain('carol@example.com')
    })

    it('hides invitations section when no invitations', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(wrapper.text()).not.toContain('Pending Invitations')
    })

    it('cancel invitation calls DELETE and removes from list', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([
        makeInvitation({ id: 'inv-1', email: 'stay@example.com' }),
        makeInvitation({ id: 'inv-2', email: 'cancel@example.com' }),
      ])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDeleteSuccess()

      const cancelBtns = wrapper.findAll('[data-testid="cancel-invitation-btn"]')
      expect(cancelBtns.length).toBe(2)
      await cancelBtns[1]!.trigger('click')
      await flushPromises()

      expect(mockDELETE).toHaveBeenCalledWith(
        '/orgs/{org_id}/invitations/{id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, id: 'inv-2' } },
        }),
      )

      expect(wrapper.text()).toContain('stay@example.com')
      expect(wrapper.text()).not.toContain('cancel@example.com')
    })

    it('sends one cancel for a double click', async () => {
      setupAuthStore('admin')
      const deletes = holdOrgRequests(mockDELETE)
      mockMembersSuccess()
      mockInvitationsSuccess()
      await mountView()
      await flushPromises()

      await clickTestId('cancel-invitation-btn')
      await flushPromises()
      await clickTestId('cancel-invitation-btn')
      expect(mockDELETE).toHaveBeenCalledOnce()

      await deletes.answer(
        '/orgs/{org_id}/invitations/{id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )
      await clickTestId('cancel-invitation-btn')
      expect(mockDELETE).toHaveBeenCalledTimes(2)
    })

    it('loads the lists again after an invitation is sent while they load', async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await gets.answer(MEMBERS_PATH, TEST_ORG_ID, ok({ items: [makeMember()] }))
      const sent = makeInvitation({ email: 'sent@example.com' })

      wrapper.findComponent({ name: 'InviteMemberDialog' }).vm.$emit('invited', sent)
      await flushPromises()
      await gets.answer(INVITATIONS_PATH, TEST_ORG_ID, ok({ items: [] }))
      await gets.answer(MEMBERS_PATH, TEST_ORG_ID, ok({ items: [makeMember()] }))
      await gets.answer(INVITATIONS_PATH, TEST_ORG_ID, ok({ items: [sent] }))

      expect(wrapper.text().match(/sent@example\.com/g)).toHaveLength(1)
    })

    it.each([
      ['heading, when the button is gone', ok(undefined), () => wrapper.get('h1').element],
      ['button, when the invitation stays', problem(500, undefined, 'internal error'), () => findTestId('cancel-invitation-btn')],
    ])('cancelling moves keyboard focus to the %s', async (_where, answer, target) => {
      setupAuthStore('admin')
      const deletes = holdOrgRequests(mockDELETE)
      mockMembersSuccess()
      mockInvitationsSuccess()
      await mountView()
      await flushPromises()
      findTestId('cancel-invitation-btn')!.focus()
      await clickTestId('cancel-invitation-btn')
      await flushPromises()
      loseFocus()
      await deletes.answer('/orgs/{org_id}/invitations/{id}', TEST_ORG_ID, answer)
      expect(document.activeElement).toBe(target())
    })

    describe('sent again', () => {
      const RESEND_PATH = '/orgs/{org_id}/invitations/{id}/resend'

      async function resend(answer: unknown) {
        setupAuthStore('admin')
        const posts = holdOrgRequests(mockPOST)
        mockMembersSuccess()
        mockInvitationsSuccess([makeInvitation({ id: 'inv-1', email: 'guest@example.com' })])
        await mountView()
        await flushPromises()
        await clickTestId('resend-invitation-btn')
        await clickTestId('resend-invitation-btn')
        expect(mockPOST).toHaveBeenCalledExactlyOnceWith(RESEND_PATH, {
          params: { path: { org_id: TEST_ORG_ID, id: 'inv-1' } },
        })
        await posts.answer(RESEND_PATH, TEST_ORG_ID, answer)
        expect((findTestId('resend-invitation-btn') as HTMLButtonElement).disabled).toBe(false)
      }

      it('says that the email went out', async () => {
        await resend(ok(makeMailedInvitation({ email: 'guest@example.com' })))

        expect(wrapper.get('[data-testid="invitation-sent"]').text()).toBe(
          'The invitation email to guest@example.com was sent again.',
        )
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      })

      it('says that no email went out, why, and what to do', async () => {
        await resend(ok(makeMailedInvitation({ email: 'guest@example.com', email_error: 'the mail server refused it' })))

        const notice = wrapper.get('[role="alert"]').text()
        expect(notice).toContain('no email went out: the mail server refused it.')
        expect(notice).toContain('Check the address')
        expect(wrapper.find('[data-testid="invitation-sent"]').exists()).toBe(false)
      })

      it('shows a refusal, such as that of the hourly limit', async () => {
        await resend(problem(429, undefined, 'hourly limit reached'))

        expect(wrapper.get('[role="alert"]').text()).toBe('hourly limit reached')
        expect(wrapper.find('[data-testid="invitation-sent"]').exists()).toBe(false)
      })

      it('says that the email may have gone out when no answer came', async () => {
        await resend(problem(504, undefined, 'timeout'))

        expect(wrapper.get('[role="alert"]').text()).toBe(
          'No answer came back, so the email may have been sent all the same.',
        )
      })
    })

    // The answer to an earlier try can be lost after the server deleted the invitation.
    it('removes an invitation that the server no longer has', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([makeInvitation({ email: 'gone@example.com' })])
      await mountView()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(404, undefined, 'invitation not found'))
      await clickTestId('cancel-invitation-btn')
      await flushPromises()

      expect(wrapper.text()).not.toContain('gone@example.com')
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    })

    it('shows error when cancelling invitation fails', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember()])
      mockInvitationsSuccess([makeInvitation({ id: 'inv-1', email: 'fail@example.com' })])
      await mountView()
      await flushPromises()

      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      const cancelBtns = wrapper.findAll('[data-testid="cancel-invitation-btn"]')
      await cancelBtns[0]!.trigger('click')
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to cancel invitation')
      // Invitation should still be in the list
      expect(wrapper.text()).toContain('fail@example.com')
    })
  })

  describe('role change error handling', () => {
    it('reverts role display and shows error when PATCH fails', async () => {
      setupAuthStore('owner')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'admin', email: 'admin@example.com' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      mockPATCH.mockReset()
      // Mock failed PATCH
      mockPATCH.mockResolvedValueOnce({
        data: undefined,
        error: { status: 403, detail: 'Forbidden' },
      })

      const view = wrapper.vm as any
      await view.changeRole('u1', 'member')
      await flushPromises()

      // Error should be displayed
      expect(wrapper.text()).toContain('Failed to change role')
      expect(findTestId('role-select-trigger')?.textContent?.trim()).toContain('Admin')
    })
  })

  // The list on the page can show a member who has become an owner since as an admin.
  describe('a refusal that keeps an owner', () => {
    it('is shown in the words of the server', async () => {
      setupAuthStore('owner')
      mockMembersSuccess([makeMember({ user_id: 'u1', role: 'admin', email: 'promoted@example.com' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      const roleRefusal = 'cannot change role of an org owner'
      mockPATCH.mockReset()
      mockPATCH.mockResolvedValueOnce(problem(403, undefined, roleRefusal))
      await (wrapper.vm as any).changeRole('u1', 'member')
      await flushPromises()
      expect(wrapper.text()).toContain(roleRefusal)

      const removeRefusal = 'Cannot remove this owner: the organization must keep at least one active owner.'
      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(403, undefined, removeRefusal))
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')
      await flushPromises()
      expect(bodyText()).toContain(removeRefusal)
      expect(wrapper.text()).toContain('promoted@example.com')
    })
  })

  describe('remove member error handling', () => {
    it('stays open until the removal ends, so a failure is seen', async () => {
      setupAuthStore('admin')
      const deletes = holdOrgRequests(mockDELETE)
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')

      await pressEscape()
      await deletes.answer(
        '/orgs/{org_id}/members/{user_id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )

      expect(bodyText()).toContain('Failed to remove member')
    })

    // The answer to an earlier try can be lost after the server removed the member.
    it('removes a member that the server no longer has', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ email: 'target@example.com' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()
      mockDELETE.mockResolvedValueOnce(problem(404, undefined, 'user not found in org'))
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')
      await flushPromises()

      expect(findTestId('confirm-remove-btn')).toBeNull()
      expect(wrapper.text()).not.toContain('target@example.com')
    })

    it('shows error and keeps dialog open when DELETE fails', async () => {
      setupAuthStore('admin')
      mockMembersSuccess([
        makeMember({ user_id: 'u1', role: 'member', email: 'target@example.com' }),
      ])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      await wrapper.find('[data-testid="remove-member-btn"]').trigger('click')
      await flushPromises()

      mockDELETE.mockReset()
      mockDELETE.mockResolvedValueOnce(problem(500, undefined, 'internal error'))

      const confirmBtn = findTestId('confirm-remove-btn')
      confirmBtn!.click()
      await flushPromises()

      // Member should still be in the list
      expect(wrapper.text()).toContain('target@example.com')
      // Error should appear in the dialog
      expect(bodyText()).toContain('Failed to remove member')
    })
  })

  describe('org switch re-fetch', () => {
    it('re-fetches members when activeOrgId changes', async () => {
      const auth = setupAuthStore('admin')
      mockMembersSuccess([makeMember({ email: 'alice@example.com' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      mockGET.mockClear()
      mockMembersSuccess([makeMember({ email: 'bob@example.com' })])
      mockInvitationsSuccess([])

      auth.activeOrgId = ORG_B_ID
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/members',
        expect.objectContaining({
          params: { path: { org_id: ORG_B_ID } },
        }),
      )
    })
  })

  describe('org switch while requests are open', () => {
    async function switchToOrgB() {
      useAuthStore().activeOrgId = ORG_B_ID
      await flushPromises()
    }

    // Shows one member and one invitation of org A.
    async function mountOrgA() {
      setupAuthStore('admin')
      mockMembersSuccess([makeMember({ user_id: 'user-a', email: 'a@example.com' })])
      mockInvitationsSuccess([makeInvitation({ id: 'inv-a', email: 'invited-a@example.com' })])
      await mountView()
      await flushPromises()
    }

    it("keeps the current org's members when the previous org's list arrives last", async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(
        MEMBERS_PATH,
        ORG_B_ID,
        ok({ items: [makeMember({ email: 'b@example.com' })] }),
      )
      await gets.answer(INVITATIONS_PATH, ORG_B_ID, ok({ items: [] }))
      await gets.answer(
        MEMBERS_PATH,
        TEST_ORG_ID,
        ok({ items: [makeMember({ email: 'a@example.com' })] }),
      )

      expect(wrapper.text()).toContain('b@example.com')
      expect(wrapper.text()).not.toContain('a@example.com')
    })

    it.each(['an error response', 'a thrown request'])(
      "keeps the current org's members when the previous org's list ends in %s",
      async (outcome) => {
        setupAuthStore('admin')
        const gets = holdOrgRequests(mockGET)
        await mountView()
        await switchToOrgB()

        await gets.answer(
          MEMBERS_PATH,
          ORG_B_ID,
          ok({ items: [makeMember({ email: 'b@example.com' })] }),
        )
        await gets.answer(INVITATIONS_PATH, ORG_B_ID, ok({ items: [] }))
        if (outcome === 'a thrown request') {
          await gets.fail(MEMBERS_PATH, TEST_ORG_ID)
        } else {
          await gets.answer(MEMBERS_PATH, TEST_ORG_ID, problem(500, undefined, 'internal error'))
        }

        expect(wrapper.text()).toContain('b@example.com')
        expect(wrapper.text()).not.toContain('Failed to load members')
      },
    )

    it("keeps loading until the current org's list arrives", async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await switchToOrgB()

      await gets.answer(
        MEMBERS_PATH,
        TEST_ORG_ID,
        ok({ items: [makeMember({ email: 'a@example.com' })] }),
      )

      expect(wrapper.text()).toContain('Loading members')
      expect(wrapper.text()).not.toContain('a@example.com')
    })

    it("does not show the previous org's invitations when they arrive last", async () => {
      setupAuthStore('admin')
      const gets = holdOrgRequests(mockGET)
      await mountView()
      await gets.answer(MEMBERS_PATH, TEST_ORG_ID, ok({ items: [makeMember()] }))
      await switchToOrgB()

      await gets.answer(
        MEMBERS_PATH,
        ORG_B_ID,
        ok({ items: [makeMember({ email: 'b@example.com' })] }),
      )
      await gets.answer(INVITATIONS_PATH, ORG_B_ID, ok({ items: [] }))
      await gets.answer(
        INVITATIONS_PATH,
        TEST_ORG_ID,
        ok({ items: [makeInvitation({ email: 'invited-a@example.com' })] }),
      )

      expect(wrapper.text()).toContain('b@example.com')
      expect(wrapper.text()).not.toContain('invited-a@example.com')
    })

    it('closes the remove confirmation, so it cannot remove a member of the other org', async () => {
      await mountOrgA()
      await clickTestId('remove-member-btn')
      await flushPromises()
      expect(findTestId('confirm-remove-btn')).not.toBeNull()

      mockMembersSuccess([])
      mockInvitationsSuccess([])
      await switchToOrgB()

      expect(findTestId('confirm-remove-btn')).toBeNull()
    })

    it("acts in the row's own org when the switch has not reached the view", async () => {
      await mountOrgA()
      await clickTestId('remove-member-btn')
      await flushPromises()
      mockDELETE.mockResolvedValue(ok(undefined))
      mockPatchSuccess('user-a', 'viewer')
      mockMembersSuccess([])
      mockInvitationsSuccess([])

      useAuthStore().activeOrgId = ORG_B_ID
      ;(wrapper.vm as any).changeRole('user-a', 'viewer')
      findTestId('confirm-remove-btn')!.click()
      findTestId('cancel-invitation-btn')!.click()
      await flushPromises()

      const inOrgA = (path: object) =>
        expect.objectContaining({ params: { path: { org_id: TEST_ORG_ID, ...path } } })
      expect(mockPATCH.mock.calls).toEqual([
        ['/orgs/{org_id}/members/{user_id}', inOrgA({ user_id: 'user-a' })],
      ])
      expect(mockDELETE.mock.calls).toEqual([
        ['/orgs/{org_id}/members/{user_id}', inOrgA({ user_id: 'user-a' })],
        ['/orgs/{org_id}/invitations/{id}', inOrgA({ id: 'inv-a' })],
      ])
    })

    // One user can be a member of both orgs, so a late result names a row that exists in each.
    it("leaves the current org's rows alone when the previous org's actions finish", async () => {
      const patches = holdOrgRequests(mockPATCH)
      const deletes = holdOrgRequests(mockDELETE)
      await mountOrgA()
      ;(wrapper.vm as any).changeRole('user-a', 'admin')
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')
      await clickTestId('cancel-invitation-btn')

      mockMembersSuccess([
        makeMember({ user_id: 'user-a', email: 'a@example.com', role: 'viewer' }),
      ])
      mockInvitationsSuccess([makeInvitation({ id: 'inv-b' })])
      await switchToOrgB()
      await patches.answer(
        '/orgs/{org_id}/members/{user_id}',
        TEST_ORG_ID,
        ok({ user_id: 'user-a', role: 'admin', active: true, scim_exempt: false }),
      )
      await deletes.answer('/orgs/{org_id}/members/{user_id}', TEST_ORG_ID, ok(undefined))
      await deletes.answer(
        '/orgs/{org_id}/invitations/{id}',
        TEST_ORG_ID,
        problem(500, undefined, 'internal error'),
      )

      expect(wrapper.text()).toContain('a@example.com')
      expect(findTestId('role-select-trigger')!.textContent).toContain('Viewer')
      expect(wrapper.text()).not.toContain('Failed to')
    })

    it("can remove in the current org while the previous org's request is open", async () => {
      setupAuthStore('admin')
      holdOrgRequests(mockDELETE)
      mockMembersSuccess([makeMember({ user_id: 'user-a' })])
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')

      mockMembersSuccess([makeMember({ user_id: 'user-b' })])
      mockInvitationsSuccess([])
      await switchToOrgB()
      await clickTestId('remove-member-btn')
      await flushPromises()
      await clickTestId('confirm-remove-btn')

      expect(mockDELETE).toHaveBeenLastCalledWith(
        '/orgs/{org_id}/members/{user_id}',
        expect.objectContaining({ params: { path: { org_id: ORG_B_ID, user_id: 'user-b' } } }),
      )
    })

    it('does not list an invitation whose send finished in the previous org', async () => {
      const posts = holdOrgRequests(mockPOST)
      await mountOrgA()
      await clickTestId('invite-member-btn')
      await flushPromises()
      await setInputValue('invite-email-input', 'late@example.com')
      await flushPromises()
      await clickTestId('send-invite-btn')

      mockMembersSuccess([makeMember({ email: 'b@example.com' })])
      mockInvitationsSuccess([])
      await switchToOrgB()
      await posts.answer(
        INVITATIONS_PATH,
        TEST_ORG_ID,
        ok(makeInvitation({ email: 'late@example.com' })),
      )

      expect(wrapper.text()).toContain('b@example.com')
      expect(wrapper.text()).not.toContain('late@example.com')
    })
  })

  describe('API integration', () => {
    it('fetches members with correct URL and options', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/members',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID } },
        }),
      )
    })

    it('fetches invitations with correct URL', async () => {
      setupAuthStore('admin')
      mockMembersSuccess()
      mockInvitationsSuccess([])
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/orgs/{org_id}/invitations',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID } },
        }),
      )
    })
  })
})
