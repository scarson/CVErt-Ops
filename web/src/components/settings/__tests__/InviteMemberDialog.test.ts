// ABOUTME: Tests for the invite member dialog component.
// ABOUTME: Covers form rendering, role restrictions, submission, success state, and event emission.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { answerUnsavedChanges, isAskingAboutChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import InviteMemberDialog from '@/components/settings/InviteMemberDialog.vue'
import { clickTestId, findTestId, getInput, pressEscape, setInputValue } from '@/__tests__/dom'
import { makeInvitation, makeMailedInvitation, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ params: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: vi.fn<(...args: unknown[]) => unknown>(),
    DELETE: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'

function makeInvitationEntry(overrides: Parameters<typeof makeInvitation>[0] = {}) {
  return makeInvitation({ email: 'newuser@example.com', ...overrides })
}

function mockInviteSuccess(entry = makeInvitationEntry()) {
  mockPOST.mockResolvedValueOnce(ok(entry))
}

let wrapper: VueWrapper

async function mountDialog(props: { open?: boolean; currentUserRole?: string } = {}) {
  wrapper = mount(InviteMemberDialog, {
    props: { open: true, currentUserRole: 'admin', ...props },
    attachTo: document.body,
  })
  return wrapper
}

describe('InviteMemberDialog', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockPOST.mockReset()

    const auth = useAuthStore()
    auth.activeOrgId = TEST_ORG_ID
  })

  afterEach(() => {
    wrapper?.unmount()
  })

  it('renders email input and role select', async () => {
    await mountDialog()
    await flushPromises()

    expect(findTestId('invite-email-input')).not.toBeNull()
    expect(findTestId('invite-role-trigger')).not.toBeNull()
  })

  describe('role options limited by currentUserRole', () => {
    it('owner can invite admin, member, viewer', async () => {
      await mountDialog({ currentUserRole: 'owner' })
      await flushPromises()

      // Access computed availableRoles via component instance
      const vm = wrapper.vm as any
      expect(vm.availableRoles).toEqual(['admin', 'member', 'viewer'])
    })

    // The server refuses only a role above the caller's own.
    it('admin can invite admin, member, viewer', async () => {
      await mountDialog({ currentUserRole: 'admin' })
      await flushPromises()

      const vm = wrapper.vm as any
      expect(vm.availableRoles).toEqual(['admin', 'member', 'viewer'])
    })
  })

  it('send button disabled when email is empty', async () => {
    await mountDialog()
    await flushPromises()

    const btn = findTestId('send-invite-btn') as HTMLButtonElement
    expect(btn).not.toBeNull()
    expect(btn.disabled).toBe(true)
  })

  it('send button enabled when email has a value', async () => {
    await mountDialog()
    await flushPromises()

    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()

    const btn = findTestId('send-invite-btn') as HTMLButtonElement
    expect(btn.disabled).toBe(false)
  })

  it('submits invitation correctly', async () => {
    const entry = makeInvitationEntry({ email: 'test@example.com', role: 'member' })
    mockInviteSuccess(entry)

    await mountDialog()
    await flushPromises()

    await setInputValue('invite-email-input', 'test@example.com')
    await flushPromises()

    await clickTestId('send-invite-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/invitations',
      expect.objectContaining({
        params: { path: { org_id: TEST_ORG_ID } },
        body: { email: 'test@example.com', role: 'member' },
      }),
    )
  })

  it('shows success message after success', async () => {
    mockInviteSuccess()

    await mountDialog()
    await flushPromises()

    await setInputValue('invite-email-input', 'newuser@example.com')
    await flushPromises()

    await clickTestId('send-invite-btn')
    await flushPromises()

    const successMsg = findTestId('invite-success')
    expect(successMsg).not.toBeNull()
    expect(successMsg!.textContent).toContain('Invitation sent')
  })

  it('says that no email went out, why, and what to do', async () => {
    const entry = makeMailedInvitation({ email: 'newuser@example.com', email_error: 'no mail server is configured' })
    mockInviteSuccess(entry)
    await mountDialog()
    await setInputValue('invite-email-input', 'newuser@example.com')
    await clickTestId('send-invite-btn')
    await flushPromises()

    expect(findTestId('invite-success')).toBeNull()
    const notice = findTestId('invite-no-email')!
    expect(notice.getAttribute('role')).toBe('alert')
    expect(notice.textContent).toContain(
      'The invitation for newuser@example.com is stored, but no email went out: no mail server is configured.',
    )
    expect(notice.textContent).toContain('send the email again under Pending Invitations')
    expect(wrapper.emitted('invited')).toEqual([[entry]])
    expect(findTestId('send-invite-btn')).toBeNull()

    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(findTestId('invite-no-email')).toBeNull()
  })

  it('emits invited event on success', async () => {
    const entry = makeInvitationEntry()
    mockInviteSuccess(entry)

    await mountDialog()
    await flushPromises()

    await setInputValue('invite-email-input', 'newuser@example.com')
    await flushPromises()

    await clickTestId('send-invite-btn')
    await flushPromises()

    expect(wrapper.emitted('invited')).toBeTruthy()
    expect(wrapper.emitted('invited')![0]).toEqual([entry])
  })

  it('resets form when dialog closes and reopens', async () => {
    mockInviteSuccess()

    await mountDialog()
    await flushPromises()

    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()

    await clickTestId('send-invite-btn')
    await flushPromises()

    // Close the dialog
    await wrapper.setProps({ open: false })
    await flushPromises()

    // Reopen
    await wrapper.setProps({ open: true })
    await flushPromises()

    const emailInput = getInput('invite-email-input')
    expect(emailInput.value).toBe('')
    expect(findTestId('invite-success')).toBeNull()
  })

  it('stays open until the request ends, so its result is seen', async () => {
    const requests = holdOrgRequests(mockPOST)
    await mountDialog()
    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()
    await clickTestId('send-invite-btn')

    await pressEscape()
    expect(wrapper.emitted('update:open')).toBeUndefined()

    await requests.answer('/orgs/{org_id}/invitations', TEST_ORG_ID, problem(500, undefined, 'boom'))
    // What was typed is still there, so the app asks before it is lost.
    await pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()
    expect(isAskingAboutChanges.value).toBe(true)
    answerUnsavedChanges(true)
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  it('closes without a question once the invitation was sent', async () => {
    mockInviteSuccess()
    await mountDialog()
    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()
    await clickTestId('send-invite-btn')
    await flushPromises()
    await pressEscape()
    await flushPromises()
    expect(isAskingAboutChanges.value).toBe(false)
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  it('shows a refusal for the limit on invitation emails with its wait, and keeps what was typed', async () => {
    const refusal = 'Hourly limit on invitation emails reached. Try again in 12 minutes.'
    mockPOST.mockResolvedValueOnce(problem(429, undefined, refusal, { headers: { 'Retry-After': '700' } }))
    await mountDialog()
    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()
    await clickTestId('send-invite-btn')
    await flushPromises()

    expect(findTestId('invite-error')?.textContent?.trim()).toBe(refusal)
    expect(wrapper.emitted('invited')).toBeUndefined()
    expect(wrapper.emitted('unconfirmed')).toBeUndefined()
    expect(getInput('invite-email-input').value).toBe('user@example.com')
  })

  it('says that an invitation without an answer may have been created, and has the list loaded again', async () => {
    mockPOST.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
    await mountDialog()
    await setInputValue('invite-email-input', 'user@example.com')
    await flushPromises()
    await clickTestId('send-invite-btn')
    await flushPromises()

    expect(findTestId('invite-error')?.textContent?.trim()).toBe(
      'No answer came back, so the invitation may have been created all the same. Look for it under Pending Invitations before you try again.',
    )
    expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
    expect(wrapper.emitted('invited')).toBeUndefined()
    expect(getInput('invite-email-input').value).toBe('user@example.com')
  })
})
