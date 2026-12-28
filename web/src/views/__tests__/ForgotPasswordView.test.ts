// ABOUTME: Tests for the forgot password page view.
// ABOUTME: Covers form rendering, the neutral answer (anti-enumeration), request failures, and auth store integration.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: Record<string, unknown> }>(() => ({ query: {} })),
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
import { useAuthStore } from '@/stores/auth'
import ForgotPasswordView from '@/views/ForgotPasswordView.vue'

async function mountForgotPassword() {
  return mount(ForgotPasswordView)
}

describe('ForgotPasswordView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
  })

  describe('rendering', () => {
    it('renders email input', async () => {
      const wrapper = await mountForgotPassword()
      const emailInput = wrapper.find('input[type="email"]')
      expect(emailInput.exists()).toBe(true)
    })

    it('renders submit button with correct text', async () => {
      const wrapper = await mountForgotPassword()
      const button = wrapper.find('button[type="submit"]')
      expect(button.exists()).toBe(true)
      expect(button.text()).toContain('Send reset link')
    })

    it('renders heading text', async () => {
      const wrapper = await mountForgotPassword()
      expect(wrapper.text()).toContain('Forgot your password?')
    })

    it('renders back to login link', async () => {
      const wrapper = await mountForgotPassword()
      const loginLink = wrapper.find('a[href="/login"]')
      expect(loginLink.exists()).toBe(true)
      expect(wrapper.text()).toContain('Back to login')
    })
  })

  describe('form submission', () => {
    it('calls auth store forgotPassword on submit', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'forgotPassword').mockResolvedValue({ success: true })

      const wrapper = await mountForgotPassword()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(auth.forgotPassword).toHaveBeenCalledWith('user@example.com')
    })

    it('shows success message after successful submit', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'forgotPassword').mockResolvedValue({ success: true })

      const wrapper = await mountForgotPassword()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.text()).toContain('If an account with that email exists')
    })

    it('shows success message even on failure (anti-enumeration)', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'forgotPassword').mockResolvedValue({
        success: false,
        error: 'something went wrong',
      })

      const wrapper = await mountForgotPassword()

      await wrapper.find('input[type="email"]').setValue('nobody@example.com')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      // Anti-enumeration: same success message regardless of result.
      expect(wrapper.text()).toContain('If an account with that email exists')
    })

    it('hides the form after submission', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'forgotPassword').mockResolvedValue({ success: true })

      const wrapper = await mountForgotPassword()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.find('form').exists()).toBe(false)
    })

    it('disables button while submitting', async () => {
      const auth = useAuthStore()
      let resolveForgot: (value: { success: boolean }) => void
      vi.spyOn(auth, 'forgotPassword').mockImplementation(
        () =>
          new Promise((resolve) => {
            resolveForgot = resolve
          }),
      )

      const wrapper = await mountForgotPassword()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('form').trigger('submit')
      await nextTick()

      const submitButton = wrapper.find('button[type="submit"]')
      expect(submitButton.attributes('disabled')).toBeDefined()
      expect(submitButton.text()).toContain('Sending...')

      resolveForgot!({ success: true })
      await flushPromises()
    })
  })

  describe('answers to the request', () => {
    const NEUTRAL = 'If an account with that email exists'

    async function submit(answer: () => Promise<unknown>) {
      vi.mocked(client.POST).mockImplementation(answer as any)
      const wrapper = await mountForgotPassword()
      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      return wrapper
    }

    function answered(status: number, detail?: string) {
      const error = detail === undefined ? undefined : { type: 'about:blank', status, detail }
      return () => Promise.resolve({ error, response: { status, ok: status < 400 } as Response })
    }

    it.each([
      ['200', answered(200)],
      ['400', answered(400, 'refused')],
      ['403', answered(403, 'refused')],
      ['404', answered(404, 'no such account')],
      ['409', answered(409, 'the account is disabled')],
      ['422', answered(422, 'validation failed')],
    ])('gives the same neutral message on %s', async (_, answer) => {
      const wrapper = await submit(answer)

      expect(wrapper.text()).toContain(NEUTRAL)
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.find('form').exists()).toBe(false)
    })

    it.each([
      ['429', answered(429, 'slow down'), 'Too many requests. Wait a few minutes and try again.'],
      ['500', answered(500, 'internal error'), 'The request failed. Check your connection and try again.'],
      ['502 with no body', answered(502), 'The request failed. Check your connection and try again.'],
      // The client answers 503 for a request that never reached the server.
      ['a network failure', answered(503, 'Could not reach the server.'), 'The request failed. Check your connection and try again.'],
      ['an unreadable answer', () => Promise.reject(new SyntaxError('not JSON')), 'The request failed. Check your connection and try again.'],
    ])('shows an error and keeps the form on %s', async (_, answer, message) => {
      const wrapper = await submit(answer)

      expect(wrapper.get('[role="alert"]').text()).toBe(message)
      expect(wrapper.text()).not.toContain(NEUTRAL)
      expect((wrapper.get('input[type="email"]').element as HTMLInputElement).value).toBe('user@example.com')
      expect(wrapper.get('button[type="submit"]').attributes('disabled')).toBeUndefined()
    })

    it('clears the error when a second request succeeds', async () => {
      const wrapper = await submit(answered(429, 'slow down'))
      vi.mocked(client.POST).mockImplementation(answered(200) as any)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.text()).toContain(NEUTRAL)
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    })
  })
})
