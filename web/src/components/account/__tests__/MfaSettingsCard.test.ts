// ABOUTME: Tests for the account page's two-factor authentication card.
// ABOUTME: Covers listing methods and requirements, adding, removing, regenerating codes, and OAuth-only accounts.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_INVALID_PASSWORD } from '@/lib/api/problems'
import { MfaEnrollmentStub } from '@/__tests__/stubs'
import { makeUser, ok, problem } from '@/__tests__/fixtures'
import { bodyQuery, confirmPassword } from '@/__tests__/passwordDialog'
import MfaSettingsCard from '../MfaSettingsCard.vue'

enableAutoUnmount(afterEach)

const mockPush = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('vue-router', () => ({
  useRoute: () => ({ fullPath: '/settings/account' }),
  useRouter: () => ({ push: mockPush }),
}))

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
    DELETE: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import client from '@/lib/api/client'

const mockGET = vi.mocked(client.GET)
const mockPOST = vi.mocked(client.POST)
const mockDELETE = vi.mocked(client.DELETE)

function methodsResponse(overrides: Record<string, unknown> = {}) {
  return {
    data: {
      methods: [{ method: 'totp', created_at: '2026-10-01T12:00:00Z' }],
      recovery_codes_remaining: 8,
      required: false,
      required_reasons: [],
      ...overrides,
    },
    error: undefined,
    response: { status: 200 } as Response,
  } as any
}

function signIn(hasPassword = true) {
  useAuthStore().user = makeUser({
    email: 'me@example.com',
    display_name: 'Me',
    has_password: hasPassword,
  })
}

async function mountCard() {
  const wrapper = mount(MfaSettingsCard, {
    attachTo: document.body,
    global: { stubs: { MfaEnrollment: MfaEnrollmentStub } },
  })
  await flushPromises()
  return wrapper
}

describe('MfaSettingsCard', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
    document.body.innerHTML = ''
    signIn()
  })

  it('lists enrolled methods and remaining recovery codes', async () => {
    mockGET.mockResolvedValueOnce(methodsResponse())
    const wrapper = await mountCard()

    expect(mockGET).toHaveBeenCalledWith('/auth/mfa/methods')
    expect(wrapper.text()).toContain('Authenticator app')
    expect(wrapper.text()).toContain('8 recovery codes left')
    expect(wrapper.find('[data-testid="recovery-codes-low"]').exists()).toBe(false)
  })

  it('warns when two or fewer recovery codes remain', async () => {
    mockGET.mockResolvedValueOnce(methodsResponse({ recovery_codes_remaining: 2 }))
    const wrapper = await mountCard()

    expect(wrapper.find('[data-testid="recovery-codes-low"]').exists()).toBe(true)
  })

  it('explains why MFA is required', async () => {
    mockGET.mockResolvedValueOnce(
      methodsResponse({
        required: true,
        required_reasons: [{ source: 'site_admin' }, { source: 'org_policy', org_name: 'Acme' }],
      }),
    )
    const wrapper = await mountCard()

    expect(wrapper.text()).toContain('Required because')
    expect(wrapper.text()).toContain('you are a site administrator')
    expect(wrapper.text()).toContain('Acme requires it for all members')
  })

  it('shows recovery codes after the first enrollment, then reloads the methods', async () => {
    mockGET.mockResolvedValueOnce(methodsResponse({ methods: [], recovery_codes_remaining: 0 }))
    mockGET.mockResolvedValueOnce(methodsResponse())
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="add-mfa-method"]').trigger('click')
    expect(wrapper.findComponent(MfaEnrollmentStub).props('enrolledMethods')).toEqual([])
    expect(wrapper.findComponent(MfaEnrollmentStub).props('requirePassword')).toBe(true)
    wrapper.findComponent(MfaEnrollmentStub).vm.$emit('enrolled', ['abcde-12345'])
    await flushPromises()

    expect(wrapper.text()).toContain('abcde-12345')
    await wrapper.find('input#recovery-codes-saved').setValue(true)
    await wrapper.find('[data-testid="recovery-codes-done"]').trigger('click')
    await flushPromises()

    expect(mockGET).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).not.toContain('abcde-12345')
  })

  it('reloads without a code screen when adding a second method', async () => {
    mockGET.mockResolvedValue(methodsResponse())
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="add-mfa-method"]').trigger('click')
    expect(wrapper.findComponent(MfaEnrollmentStub).props('enrolledMethods')).toEqual(['totp'])
    wrapper.findComponent(MfaEnrollmentStub).vm.$emit('enrolled', [])
    await flushPromises()

    expect(wrapper.find('[data-testid="recovery-codes-done"]').exists()).toBe(false)
    expect(mockGET).toHaveBeenCalledTimes(2)
  })

  it('moves focus along with the step, never leaving it on a control that is gone', async () => {
    mockGET.mockResolvedValue(methodsResponse({ methods: [], recovery_codes_remaining: 0 }))
    const wrapper = await mountCard()
    expect(document.activeElement).toBe(document.body)
    const add = async () => {
      await wrapper.find('[data-testid="add-mfa-method"]').trigger('click')
      expect(document.activeElement?.contains(wrapper.find('[data-testid="mfa-enrollment"]').element)).toBe(true)
      expect(document.activeElement).not.toBe(document.body)
    }

    await add()
    await wrapper.find('[data-testid="cancel-add-mfa-method"]').trigger('click')
    expect(document.activeElement?.id).toBe('mfa-methods-heading')

    await add()
    wrapper.findComponent(MfaEnrollmentStub).vm.$emit('enrolled', ['abcde-12345'])
    await flushPromises()
    expect(document.activeElement?.textContent).toContain('Save these recovery codes')
    expect(document.activeElement).not.toBe(document.body)
    await wrapper.find('input#recovery-codes-saved').setValue(true)
    await wrapper.find('[data-testid="recovery-codes-done"]').trigger('click')
    await flushPromises()
    expect(document.activeElement?.id).toBe('mfa-methods-heading')
  })

  it('removes a method after password confirmation', async () => {
    mockGET.mockResolvedValue(methodsResponse())
    mockDELETE.mockResolvedValueOnce({ data: undefined, error: undefined, response: { status: 204 } as Response } as any)
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="remove-totp"]').trigger('click')
    await flushPromises()
    await confirmPassword('my-password-123456')

    expect(mockDELETE).toHaveBeenCalledWith('/auth/mfa/methods/{method}', {
      params: { path: { method: 'totp' } },
      body: { current_password: 'my-password-123456' },
    })
    expect(mockGET).toHaveBeenCalledTimes(2)
  })

  it('shows the server reason when a required method cannot be removed', async () => {
    mockGET.mockResolvedValue(methodsResponse())
    mockDELETE.mockResolvedValueOnce({
      data: undefined,
      error: { status: 403, detail: 'MFA is required and cannot be disabled' },
      response: { status: 403 } as Response,
    } as any)
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="remove-totp"]').trigger('click')
    await flushPromises()
    await confirmPassword('my-password-123456')

    expect(bodyQuery('#password-confirm-error')?.textContent?.trim()).toBe('MFA is required and cannot be disabled')
  })

  it('regenerates recovery codes after password confirmation', async () => {
    mockGET.mockResolvedValue(methodsResponse())
    mockPOST.mockResolvedValueOnce({
      data: { recovery_codes: ['zzzzz-99999'] },
      error: undefined,
      response: { status: 200 } as Response,
    } as any)
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="regenerate-recovery-codes"]').trigger('click')
    await flushPromises()
    await confirmPassword('my-password-123456')

    expect(mockPOST).toHaveBeenCalledWith('/auth/mfa/recovery-codes/regenerate', {
      body: { current_password: 'my-password-123456' },
    })
    expect(wrapper.text()).toContain('zzzzz-99999')
  })

  it('reports a wrong password in the dialog', async () => {
    mockGET.mockResolvedValue(methodsResponse())
    mockPOST.mockResolvedValueOnce({
      data: undefined,
      error: { type: PROBLEM_INVALID_PASSWORD, status: 401, detail: 'current password incorrect' },
      response: { status: 401 } as Response,
    } as any)
    const wrapper = await mountCard()

    await wrapper.find('[data-testid="regenerate-recovery-codes"]').trigger('click')
    await flushPromises()
    await confirmPassword('wrong-password-12345')

    expect(bodyQuery('#password-confirm-error')?.textContent?.trim()).toBe('Your password is not correct.')
  })

  it('hides password-gated actions of an account without a password and says why', async () => {
    signIn(false)
    mockGET.mockResolvedValueOnce(methodsResponse())
    const wrapper = await mountCard()

    expect(wrapper.find('[data-testid="remove-totp"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="regenerate-recovery-codes"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('need a password')
  })

  describe('adding a method to an account without a password', () => {
    beforeEach(() => signIn(false))

    async function startAdding() {
      mockGET.mockResolvedValue(methodsResponse({ methods: [], recovery_codes_remaining: 0 }))
      const wrapper = await mountCard()
      await wrapper.find('[data-testid="add-mfa-method"]').trigger('click')
      return wrapper
    }

    async function refuse(wrapper: Awaited<ReturnType<typeof startAdding>>) {
      wrapper.findComponent(MfaEnrollmentStub).vm.$emit('recent-sign-in-required')
      await flushPromises()
      return wrapper.find('[data-testid="sign-in-again"]')
    }

    it('says in advance that the sign-in must be recent, and asks for no password', async () => {
      mockGET.mockResolvedValue(methodsResponse({ methods: [], recovery_codes_remaining: 0 }))
      const wrapper = await mountCard()
      expect(wrapper.text()).toContain('within 10 minutes of signing in')
      expect(wrapper.find('[data-testid="sign-in-again"]').exists()).toBe(false)

      await wrapper.find('[data-testid="add-mfa-method"]').trigger('click')
      expect(wrapper.findComponent(MfaEnrollmentStub).props('requirePassword')).toBe(false)
    })

    it('does not mention the limit when every method is enrolled', async () => {
      mockGET.mockResolvedValue(
        methodsResponse({
          methods: [
            { method: 'totp', created_at: '2026-10-01T12:00:00Z' },
            { method: 'email_otp', created_at: '2026-10-01T12:00:00Z' },
          ],
        }),
      )
      expect((await mountCard()).text()).not.toContain('within 10 minutes of signing in')
    })

    it('offers to sign in again after a refusal, and comes back to this page', async () => {
      const wrapper = await startAdding()
      const button = await refuse(wrapper)
      expect(wrapper.findComponent(MfaEnrollmentStub).exists()).toBe(false)
      expect(document.activeElement?.textContent).toContain('You signed in more than 10 minutes ago')
      expect(document.activeElement).not.toBe(document.body)

      mockPOST.mockResolvedValueOnce(ok(undefined))
      await button.trigger('click')
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledWith('/auth/logout')
      expect(useAuthStore().user).toBeNull()
      expect(useAuthStore().signInNotice).toContain('Sign in again')
      expect(mockPush).toHaveBeenCalledWith({ name: 'login', query: { redirect: '/settings/account' } })
    })

    it('stays on the page when signing out fails', async () => {
      const wrapper = await startAdding()
      const button = await refuse(wrapper)
      mockPOST.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
      await button.trigger('click')
      await flushPromises()

      expect(mockPush).not.toHaveBeenCalled()
      expect(wrapper.find('[role="alert"]').text()).toContain('internal error')
      expect(wrapper.find('[data-testid="sign-in-again"]').attributes('disabled')).toBeUndefined()
    })
  })

  it('shows an error when the methods cannot be loaded', async () => {
    mockGET.mockResolvedValueOnce({
      data: undefined,
      error: { status: 503, detail: 'Could not reach the server. Check your connection and try again.' },
      response: { status: 503 } as Response,
    } as any)
    const wrapper = await mountCard()

    expect(wrapper.find('[role="alert"]').text()).toContain('Could not reach the server')
  })
})
