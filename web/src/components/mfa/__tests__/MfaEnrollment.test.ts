// ABOUTME: Tests for the MFA enrollment flow shared by sign-in and the account page.
// ABOUTME: Covers TOTP setup/QR/secret/copy/confirm, email OTP setup/confirm, and every error type.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import {
  PROBLEM_ENROLLMENT_EXPIRED,
  PROBLEM_INVALID_CODE,
  PROBLEM_INVALID_PASSWORD,
  PROBLEM_PENDING_SESSION_INVALID,
  PROBLEM_RECENT_SIGN_IN_REQUIRED,
} from '@/lib/api/problems'
import { ok, problem } from '@/__tests__/fixtures'
import { bodyQuery, confirmPassword } from '@/__tests__/passwordDialog'
import MfaEnrollment from '../MfaEnrollment.vue'

enableAutoUnmount(afterEach)

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import client from '@/lib/api/client'

const mockPOST = vi.mocked(client.POST)

const TOTP_SETUP = {
  qr_code_uri: 'otpauth://totp/CVErt%20Ops:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=CVErt%20Ops',
  secret: 'JBSWY3DPEHPK3PXP',
}

function mountEnrollment(enrolledMethods: string[] = []) {
  return mount(MfaEnrollment, { props: { enrolledMethods } })
}

async function startTotp(wrapper: ReturnType<typeof mountEnrollment>) {
  mockPOST.mockResolvedValueOnce(ok(TOTP_SETUP))
  await wrapper.find('[data-testid="enroll-totp"]').trigger('click')
  await flushPromises()
}

async function submitCode(wrapper: ReturnType<typeof mountEnrollment>, code: string) {
  await wrapper.find('input#enroll-code').setValue(code)
  await wrapper.find('form').trigger('submit')
  await flushPromises()
}

describe('MfaEnrollment', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
  })

  it.each(['totp', 'email_otp'])('hands a refusal for an old sign-in to the parent (%s)', async (method) => {
    const wrapper = mountEnrollment()
    mockPOST.mockResolvedValueOnce(problem(403, PROBLEM_RECENT_SIGN_IN_REQUIRED, 'sign out and sign in again'))
    await wrapper.find(`[data-testid="enroll-${method}"]`).trigger('click')
    await flushPromises()

    expect(wrapper.emitted('recent-sign-in-required')).toHaveLength(1)
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(bodyQuery('input[type="password"]')).toBeNull()
  })

  it('offers only methods that are not enrolled yet', () => {
    const wrapper = mountEnrollment(['totp'])

    expect(wrapper.find('[data-testid="enroll-totp"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="enroll-email_otp"]').exists()).toBe(true)
  })

  describe('authenticator app', () => {
    it('shows a QR code image built from the setup URI and hides the secret until asked', async () => {
      const wrapper = mountEnrollment()
      await startTotp(wrapper)

      expect(mockPOST).toHaveBeenCalledWith('/auth/mfa/totp/setup', { body: {} })
      const img = wrapper.find('img[data-testid="totp-qr"]')
      expect(img.attributes('src')).toMatch(/^data:image\/svg\+xml,/)
      expect(img.attributes('alt')).toContain('QR code')
      expect(wrapper.text()).not.toContain(TOTP_SETUP.secret)

      await wrapper.find('[data-testid="show-totp-secret"]').trigger('click')
      expect(wrapper.text()).toContain(TOTP_SETUP.secret)
    })

    it('confirms the code and emits the recovery codes', async () => {
      const wrapper = mountEnrollment()
      await startTotp(wrapper)
      mockPOST.mockResolvedValueOnce(ok({ recovery_codes: ['abcde-12345'] }))

      await submitCode(wrapper, ' 123456 ')

      expect(mockPOST).toHaveBeenLastCalledWith('/auth/mfa/totp/confirm', { body: { code: '123456' } })
      expect(wrapper.emitted('enrolled')).toEqual([[['abcde-12345']]])
    })

    it('keeps the step on a wrong code', async () => {
      const wrapper = mountEnrollment()
      await startTotp(wrapper)
      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_INVALID_CODE, 'invalid TOTP code'))

      await submitCode(wrapper, '000000')

      expect(wrapper.find('[role="alert"]').text()).toBe('That code is not correct. Try again.')
      expect(wrapper.emitted('enrolled')).toBeUndefined()
    })

    it('restarts setup with a new QR code when the enrollment expired', async () => {
      const wrapper = mountEnrollment()
      await startTotp(wrapper)
      const firstImage = wrapper.find('img[data-testid="totp-qr"]').attributes('src')
      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_ENROLLMENT_EXPIRED, 'invalid or expired enrollment token'))
      mockPOST.mockResolvedValueOnce(
        ok({
          qr_code_uri: TOTP_SETUP.qr_code_uri.replace(TOTP_SETUP.secret, 'NEWSECRETNEWSECRET'),
          secret: 'NEWSECRETNEWSECRET',
        }),
      )

      await submitCode(wrapper, '123456')

      expect(mockPOST).toHaveBeenLastCalledWith('/auth/mfa/totp/setup', { body: {} })
      expect(wrapper.find('[role="alert"]').text()).toContain('previous QR code no longer works')
      const replacement = wrapper.find('img[data-testid="totp-qr"]').attributes('src')
      expect(replacement).toMatch(/^data:image\/svg\+xml,/)
      expect(replacement).not.toBe(firstImage)
    })
  })

  describe('copying the secret key', () => {
    const descriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard')

    function setClipboard(value: unknown) {
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value })
    }

    afterEach(() => {
      if (descriptor) Object.defineProperty(navigator, 'clipboard', descriptor)
      else Reflect.deleteProperty(navigator, 'clipboard')
    })

    async function copySecret(wrapper: ReturnType<typeof mountEnrollment>) {
      await wrapper.find('[data-testid="copy-totp-secret"]').trigger('click')
      await flushPromises()
    }

    async function mountWithSecretShown() {
      const wrapper = mountEnrollment()
      await startTotp(wrapper)
      await wrapper.find('[data-testid="show-totp-secret"]').trigger('click')
      return wrapper
    }

    it('copies the secret and says so', async () => {
      const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue()
      setClipboard({ writeText })
      const wrapper = await mountWithSecretShown()

      await copySecret(wrapper)

      expect(writeText).toHaveBeenCalledWith(TOTP_SETUP.secret)
      expect(wrapper.find('[data-testid="copy-totp-secret"]').text()).toBe('Copied')
      expect(wrapper.find('[data-testid="copy-failed"]').exists()).toBe(false)
    })

    // Browsers define navigator.clipboard only for HTTPS and localhost pages.
    it.each([
      ['the page has no clipboard access', undefined],
      [
        'the browser refuses the copy',
        { writeText: () => Promise.reject(new DOMException('denied', 'NotAllowedError')) },
      ],
    ])('says the secret was not copied and lets the user finish when %s', async (_, clipboard) => {
      setClipboard(clipboard)
      const wrapper = await mountWithSecretShown()

      await copySecret(wrapper)

      expect(wrapper.find('[data-testid="copy-failed"]').attributes('role')).toBe('alert')
      expect(wrapper.find('[data-testid="copy-failed"]').text()).toContain('could not be copied')
      expect(wrapper.find('[data-testid="copy-totp-secret"]').text()).toBe('Copy')
      expect(wrapper.text()).toContain(TOTP_SETUP.secret)

      mockPOST.mockResolvedValueOnce(ok({ recovery_codes: ['abcde-12345'] }))
      await submitCode(wrapper, '123456')
      expect(wrapper.emitted('enrolled')).toEqual([[['abcde-12345']]])
    })

    it('does not say a replacement secret is copied', async () => {
      setClipboard({ writeText: () => Promise.resolve() })
      const wrapper = await mountWithSecretShown()
      await copySecret(wrapper)

      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_ENROLLMENT_EXPIRED, 'expired'))
      mockPOST.mockResolvedValueOnce(ok({ ...TOTP_SETUP, secret: 'NEWSECRETNEWSECRET' }))
      await submitCode(wrapper, '123456')
      await wrapper.find('[data-testid="show-totp-secret"]').trigger('click')

      expect(wrapper.text()).toContain('NEWSECRETNEWSECRET')
      expect(wrapper.find('[data-testid="copy-totp-secret"]').text()).toBe('Copy')
    })
  })

  describe('email code', () => {
    it('sends a code and confirms it', async () => {
      const wrapper = mountEnrollment()
      mockPOST.mockResolvedValueOnce(ok(undefined))
      await wrapper.find('[data-testid="enroll-email_otp"]').trigger('click')
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledWith('/auth/mfa/email-otp/setup', { body: {} })
      mockPOST.mockResolvedValueOnce(ok({}))
      await submitCode(wrapper, '654321')

      expect(mockPOST).toHaveBeenLastCalledWith('/auth/mfa/email-otp/confirm', { body: { code: '654321' } })
      expect(wrapper.emitted('enrolled')).toEqual([[[]]])
    })

    it('says why no code was sent, and asks for none', async () => {
      const refusal = 'This server cannot send email because no mail server is configured.'
      const wrapper = mountEnrollment()
      mockPOST.mockResolvedValueOnce(problem(503, undefined, refusal))
      await wrapper.find('[data-testid="enroll-email_otp"]').trigger('click')
      await flushPromises()

      expect(wrapper.get('[role="alert"]').text()).toBe(refusal)
      expect(wrapper.find('input#enroll-code').exists()).toBe(false)
    })
  })

  describe('for a signed-in user, who must give the current password', () => {
    async function chooseMethod(method: string) {
      const wrapper = mount(MfaEnrollment, {
        props: { enrolledMethods: [], requirePassword: true },
        attachTo: document.body,
      })
      await wrapper.find(`[data-testid="enroll-${method}"]`).trigger('click')
      await flushPromises()
      return wrapper
    }

    it.each([
      ['totp', '/auth/mfa/totp/setup', TOTP_SETUP],
      ['email_otp', '/auth/mfa/email-otp/setup', undefined],
    ])('asks before it sets up %s and sends the password', async (method, path, response) => {
      const wrapper = await chooseMethod(method)
      expect(mockPOST).not.toHaveBeenCalled()

      mockPOST.mockResolvedValueOnce(ok(response))
      await confirmPassword('my-password-123456')

      expect(mockPOST).toHaveBeenCalledExactlyOnceWith(path, { body: { current_password: 'my-password-123456' } })
      expect(bodyQuery('#confirm-current-password')).toBeNull()
      expect(wrapper.find('input#enroll-code').exists()).toBe(true)
      expect(document.activeElement?.id).toBe('enroll-code')
    })

    it('reports a wrong password in the dialog and lets the user try again', async () => {
      const wrapper = await chooseMethod('totp')
      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_INVALID_PASSWORD, 'current password incorrect'))
      await confirmPassword('wrong-password-12345')

      expect(bodyQuery('#password-confirm-error')?.textContent?.trim()).toBe('Your password is not correct.')
      expect(wrapper.find('input#enroll-code').exists()).toBe(false)

      mockPOST.mockResolvedValueOnce(ok(TOTP_SETUP))
      await confirmPassword('my-password-123456')
      expect(wrapper.find('[data-testid="totp-qr"]').exists()).toBe(true)
    })

    it('keeps the choice of method when the dialog is cancelled', async () => {
      const wrapper = await chooseMethod('totp')
      ;[...document.body.querySelectorAll<HTMLElement>('[data-testid="password-confirm-form"] button')]
        .find((b) => b.textContent?.trim() === 'Cancel')!
        .click()
      await flushPromises()

      expect(bodyQuery('#confirm-current-password')).toBeNull()
      expect(mockPOST).not.toHaveBeenCalled()
      expect(wrapper.find('[data-testid="enroll-totp"]').exists()).toBe(true)
    })

    it('goes back to the choice of method when the enrollment expired', async () => {
      const wrapper = await chooseMethod('totp')
      mockPOST.mockResolvedValueOnce(ok(TOTP_SETUP))
      await confirmPassword('my-password-123456')
      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_ENROLLMENT_EXPIRED, 'invalid or expired enrollment token'))
      await submitCode(wrapper, '123456')

      expect(mockPOST).toHaveBeenCalledTimes(2)
      expect(wrapper.find('[role="alert"]').text()).toContain('Setup timed out')
      expect(wrapper.find('[data-testid="enroll-totp"]').exists()).toBe(true)
    })

    it('closes the dialog when the session is no longer valid', async () => {
      const wrapper = await chooseMethod('totp')
      mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_PENDING_SESSION_INVALID, 'session invalidated'))
      await confirmPassword('my-password-123456')

      expect(wrapper.emitted('session-expired')).toHaveLength(1)
      expect(bodyQuery('#confirm-current-password')).toBeNull()
    })
  })

  it('emits session-expired when the sign-in session is no longer valid', async () => {
    const wrapper = mountEnrollment()
    mockPOST.mockResolvedValueOnce(problem(401, PROBLEM_PENDING_SESSION_INVALID, 'invalid or expired pending token'))

    await wrapper.find('[data-testid="enroll-totp"]').trigger('click')
    await flushPromises()

    expect(wrapper.emitted('session-expired')).toHaveLength(1)
  })

  it('shows the server detail for other failures', async () => {
    const wrapper = mountEnrollment()
    mockPOST.mockResolvedValueOnce(problem(409, undefined, 'totp already enrolled'))

    await wrapper.find('[data-testid="enroll-totp"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[role="alert"]').text()).toBe('totp already enrolled')
  })
})
