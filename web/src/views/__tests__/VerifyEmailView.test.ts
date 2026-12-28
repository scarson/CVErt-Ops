// ABOUTME: Tests for the email verification page view.
// ABOUTME: Covers auto-verification on mount, success/error states, a missing token and sending another email.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

const mockRouteQuery = { token: undefined as string | undefined }

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: typeof mockRouteQuery }>(() => ({ query: mockRouteQuery })),
  useRouter: vi.fn<() => { push: (...args: unknown[]) => unknown }>(() => ({
    push: vi.fn<(...args: unknown[]) => unknown>(),
  })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import client from '@/lib/api/client'
import { makeUser, ok, problem } from '@/__tests__/fixtures'
import { useAuthStore } from '@/stores/auth'
import VerifyEmailView from '@/views/VerifyEmailView.vue'

async function mountVerifyEmail() {
  return mount(VerifyEmailView)
}

describe('VerifyEmailView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
    mockRouteQuery.token = 'valid-verification-token-hex'
  })

  describe('rendering', () => {
    it('renders heading', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: true })

      const wrapper = await mountVerifyEmail()

      expect(wrapper.text()).toContain('Email Verification')
    })
  })

  describe('auto-verification on mount', () => {
    it('calls verifyEmail with token from URL on mount', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: true })

      await mountVerifyEmail()
      await flushPromises()

      expect(auth.verifyEmail).toHaveBeenCalledWith('valid-verification-token-hex')
    })

    it('shows success message on successful verification', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: true })

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      expect(wrapper.text()).toContain('Your email has been verified successfully')
    })

    it('shows login link after successful verification', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: true })

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      const loginLink = wrapper.find('a[href="/login"]')
      expect(loginLink.exists()).toBe(true)
    })

    it('shows error message on failed verification', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: false, error: 'Token expired' })

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      expect(wrapper.text()).toContain('Token expired')
    })

    it('displays error with role="alert"', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({ success: false, error: 'Invalid token' })

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      const errorEl = wrapper.find('[role="alert"]')
      expect(errorEl.exists()).toBe(true)
      expect(errorEl.text()).toContain('Invalid token')
    })

    it('shows helpful expired link text on error', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({
        success: false,
        error: 'Verification failed',
      })

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      expect(wrapper.text()).toContain('verification link may have expired')
    })
  })

  describe('missing token', () => {
    it('shows error when no token in URL', async () => {
      mockRouteQuery.token = undefined
      const auth = useAuthStore()
      vi.spyOn(auth, 'verifyEmail')

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      expect(wrapper.text()).toContain('No verification token found')
      expect(auth.verifyEmail).not.toHaveBeenCalled()
    })

    it('shows login link when no token', async () => {
      mockRouteQuery.token = undefined

      const wrapper = await mountVerifyEmail()
      await flushPromises()

      const loginLink = wrapper.find('a[href="/login?redirect=%2Fverify-email"]')
      expect(loginLink.exists()).toBe(true)
    })
  })

  describe('sending another email', () => {
    const POST = vi.mocked(client.POST as (...args: unknown[]) => Promise<unknown>)

    async function mountFailed(options: { signedIn: boolean; token?: string }) {
      mockRouteQuery.token = options.token
      const auth = useAuthStore()
      if (options.signedIn) auth.user = makeUser()
      vi.spyOn(auth, 'verifyEmail').mockResolvedValue({
        success: false,
        error: 'invalid or expired verification token',
      })
      const wrapper = await mountVerifyEmail()
      await flushPromises()
      return wrapper
    }

    it.each([
      ['Verification email sent.'],
      ['Email already verified.'],
    ])('shows a signed-in user what the server answers: %s', async (message) => {
      POST.mockResolvedValue(ok({ message }))
      const wrapper = await mountFailed({ signedIn: true, token: 'expired' })
      expect(wrapper.get('[role="alert"]').text()).toBe('invalid or expired verification token')
      // The link can be another account's, and the email goes to the one signed in.
      expect(wrapper.text()).toContain(`We can send another one to ${makeUser().email}.`)

      await wrapper.get('button').trigger('click')
      await flushPromises()

      expect(POST).toHaveBeenCalledExactlyOnceWith('/auth/resend-verification')
      expect(wrapper.get('[role="status"]').text()).toBe(message)
    })

    it('shows why the server refused, and drops the last answer', async () => {
      const wrapper = await mountFailed({ signedIn: true, token: 'expired' })
      POST.mockResolvedValue(ok({ message: 'Verification email sent.' }))
      await wrapper.get('button').trigger('click')
      await flushPromises()

      const refusal = 'too many verification requests, please try again later'
      POST.mockResolvedValue(problem(429, undefined, refusal))
      await wrapper.get('button').trigger('click')
      await flushPromises()

      expect(wrapper.findAll('[role="alert"]').map((e) => e.text())).toContain(refusal)
      expect(wrapper.get('[role="status"]').text()).toBe('')
    })

    it('does not call the page a failure for a signed-in user who followed no link', async () => {
      const wrapper = await mountFailed({ signedIn: true })

      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.find('button').exists()).toBe(true)
    })

    it('asks a signed-out user to log in first, and returns here', async () => {
      const wrapper = await mountFailed({ signedIn: false, token: 'expired' })

      expect(wrapper.find('button').exists()).toBe(false)
      expect(wrapper.text()).toContain('Log in to get another verification email.')
      expect(wrapper.get('a').attributes('href')).toBe('/login?redirect=%2Fverify-email')
    })
  })
})
