// ABOUTME: Tests for the login page view.
// ABOUTME: Covers form rendering, validation, auth store integration, OAuth buttons, redirect behavior, and the return from a provider sign-in.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()
const mockReplace = vi.fn<(...args: unknown[]) => unknown>()
// Rebuilt for each test with only the keys that test sets, so assertions on
// the replaced query compare exact keys.
let mockRouteQuery: Record<string, string> = {}

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: typeof mockRouteQuery }>(() => ({ query: mockRouteQuery })),
  useRouter: vi.fn<() => { push: typeof mockPush; replace: typeof mockReplace }>(() => ({
    push: mockPush,
    replace: mockReplace,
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
import { PROBLEM_PENDING_SESSION_INVALID } from '@/lib/api/problems'
import { useAuthStore } from '@/stores/auth'
import LoginView from '@/views/LoginView.vue'

const mockClient = vi.mocked(client)

const stepStubs = {
  MfaChallengeStep: { name: 'MfaChallengeStep', emits: ['complete'], template: '<div data-testid="step-mfa" />' },
  ForcedPasswordStep: { name: 'ForcedPasswordStep', emits: ['complete'], template: '<div data-testid="step-password" />' },
  MfaEnrollStep: { name: 'MfaEnrollStep', emits: ['complete'], template: '<div data-testid="step-enroll" />' },
}

function mockProvidersResponse(github = true, google = true) {
  mockClient.GET.mockResolvedValueOnce({
    data: { github, google, registration_mode: 'open' },
  } as any)
}

async function mountLogin() {
  return mount(LoginView)
}

describe('LoginView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
    mockRouteQuery = {}
    mockClient.GET.mockResolvedValue({ data: { github: false, google: false, registration_mode: 'open' } } as any)
  })

  describe('rendering', () => {
    it('renders email and password inputs', async () => {
      const wrapper = await mountLogin()

      const emailInput = wrapper.find('input[type="email"]')
      const passwordInput = wrapper.find('input[type="password"]')
      expect(emailInput.exists()).toBe(true)
      expect(passwordInput.exists()).toBe(true)
    })

    it('renders labels for email and password', async () => {
      const wrapper = await mountLogin()

      const text = wrapper.text()
      expect(text).toContain('Email')
      expect(text).toContain('Password')
    })

    it('renders login button', async () => {
      const wrapper = await mountLogin()

      const button = wrapper.find('button[type="submit"]')
      expect(button.exists()).toBe(true)
      expect(button.text()).toContain('Log in')
    })

    it('renders OAuth buttons when providers are configured', async () => {
      mockProvidersResponse(true, true)
      const wrapper = await mountLogin()
      await flushPromises()

      const buttons = wrapper.findAll('button')
      const buttonTexts = buttons.map((b) => b.text())
      expect(buttonTexts.some((t) => t.includes('GitHub'))).toBe(true)
      expect(buttonTexts.some((t) => t.includes('Google'))).toBe(true)
    })

    it('hides OAuth buttons when no providers configured', async () => {
      mockProvidersResponse(false, false)
      const wrapper = await mountLogin()
      await flushPromises()

      const buttons = wrapper.findAll('button')
      const buttonTexts = buttons.map((b) => b.text())
      expect(buttonTexts.some((t) => t.includes('GitHub'))).toBe(false)
      expect(buttonTexts.some((t) => t.includes('Google'))).toBe(false)
      expect(wrapper.text()).not.toContain('or continue with')
    })

    it('renders divider with "or continue with" text when OAuth enabled', async () => {
      mockProvidersResponse(true, true)
      const wrapper = await mountLogin()
      await flushPromises()

      expect(wrapper.text()).toContain('or continue with')
    })

    it('renders register link pointing to /register', async () => {
      const wrapper = await mountLogin()

      const registerLink = wrapper.find('a[href="/register"]')
      expect(registerLink.exists()).toBe(true)
      expect(wrapper.text()).toContain('Register')
    })
  })

  describe('form submission', () => {
    it('calls auth store login with email and password on submit', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({ success: true })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(auth.login).toHaveBeenCalledWith('user@example.com', 'secret123')
    })

    it('disables login button while submitting', async () => {
      const auth = useAuthStore()
      let resolveLogin: (value: { success: boolean }) => void
      vi.spyOn(auth, 'login').mockImplementation(
        () =>
          new Promise((resolve) => {
            resolveLogin = resolve
          }),
      )

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await nextTick()

      const submitButton = wrapper.find('button[type="submit"]')
      expect(submitButton.attributes('disabled')).toBeDefined()

      resolveLogin!({ success: true })
      await flushPromises()

      expect(submitButton.attributes('disabled')).toBeUndefined()
    })

    it('shows error message on failed login', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({
        success: false,
        error: 'Invalid email or password',
      })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('bad@example.com')
      await wrapper.find('input[type="password"]').setValue('wrong')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.text()).toContain('Invalid email or password')
    })

    it('shows an error when the user cannot be loaded, as on a body that is not JSON', async () => {
      mockClient.POST.mockResolvedValue({
        data: { user_id: 'u1', pending: [] },
        response: { status: 200, ok: true } as Response,
      } as any)
      const wrapper = await mountLogin()
      await flushPromises()
      mockClient.GET.mockRejectedValue(new SyntaxError('Unexpected token <'))

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockClient.GET).toHaveBeenLastCalledWith('/auth/me')
      expect(wrapper.get('[role="alert"]').text()).toBe('Login failed')
      expect(mockPush).not.toHaveBeenCalled()
    })

    it('navigates to /cves after successful login (no redirect param)', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({ success: true })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockPush).toHaveBeenCalledWith('/cves')
    })

    it('navigates to redirect URL after successful login', async () => {
      mockRouteQuery.redirect = '/watchlists'

      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({ success: true })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('user@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockPush).toHaveBeenCalledWith('/watchlists')
    })

    it('displays error message with role="alert" for screen readers', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({
        success: false,
        error: 'Invalid email or password',
      })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('test@example.com')
      await wrapper.find('input[type="password"]').setValue('password')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      const errorEl = wrapper.find('.text-destructive')
      expect(errorEl.exists()).toBe(true)
      expect(errorEl.attributes('role')).toBe('alert')
    })

    it('associates error message with form via aria-describedby', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({
        success: false,
        error: 'Invalid email or password',
      })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('test@example.com')
      await wrapper.find('input[type="password"]').setValue('password')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      // Error element should have id and role="alert" (added in Task 4)
      const errorEl = wrapper.find('[role="alert"]')
      expect(errorEl.exists()).toBe(true)
      expect(errorEl.attributes('id')).toBe('login-error')

      // Form fields should reference the error
      const emailInput = wrapper.find('#email')
      expect(emailInput.attributes('aria-invalid')).toBe('true')
      expect(emailInput.attributes('aria-describedby')).toBe('login-error')
    })

    it('does not navigate on failed login', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({
        success: false,
        error: 'Invalid email or password',
      })

      const wrapper = await mountLogin()

      await wrapper.find('input[type="email"]').setValue('bad@example.com')
      await wrapper.find('input[type="password"]').setValue('wrong')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockPush).not.toHaveBeenCalled()
    })
  })

  describe('OAuth buttons', () => {
    // These tests replace window.location; Vitest installs it as an accessor, so
    // the descriptor is what has to be put back.
    const locationDescriptor = Object.getOwnPropertyDescriptor(window, 'location')!

    afterEach(() => {
      Object.defineProperty(window, 'location', locationDescriptor)
    })

    it('GitHub button redirects to OAuth endpoint', async () => {
      mockProvidersResponse(true, false)
      const originalLocation = window.location.href
      const hrefSetter = vi.fn<(v: string) => void>()
      Object.defineProperty(window, 'location', {
        value: {
          ...window.location,
          get href() {
            return originalLocation
          },
          set href(v: string) {
            hrefSetter(v)
          },
        },
        writable: true,
        configurable: true,
      })

      const wrapper = await mountLogin()
      await flushPromises()

      const buttons = wrapper.findAll('button')
      const githubButton = buttons.find((b) => b.text().includes('GitHub'))!
      await githubButton.trigger('click')

      expect(hrefSetter).toHaveBeenCalledWith('/api/v1/auth/oauth/github')
    })

    it('Google button redirects to OAuth endpoint', async () => {
      mockProvidersResponse(false, true)
      const originalLocation = window.location.href
      const hrefSetter = vi.fn<(v: string) => void>()
      Object.defineProperty(window, 'location', {
        value: {
          ...window.location,
          get href() {
            return originalLocation
          },
          set href(v: string) {
            hrefSetter(v)
          },
        },
        writable: true,
        configurable: true,
      })

      const wrapper = await mountLogin()
      await flushPromises()

      const buttons = wrapper.findAll('button')
      const googleButton = buttons.find((b) => b.text().includes('Google'))!
      await googleButton.trigger('click')

      expect(hrefSetter).toHaveBeenCalledWith('/api/v1/auth/oauth/google')
    })
  })
  describe('pending sign-in steps', () => {
    async function mountWithSteps() {
      const { default: LoginView } = await import('@/views/LoginView.vue')
      return mount(LoginView, { global: { stubs: stepStubs } })
    }

    async function loginInto(wrapper: Awaited<ReturnType<typeof mountWithSteps>>, pending: string[]) {
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockImplementation(async () => {
        auth.pendingSteps = pending
        return { success: false }
      })
      await wrapper.find('input[type="email"]').setValue('mfa@example.com')
      await wrapper.find('input[type="password"]').setValue('password-123456789')
      await wrapper.find('form').trigger('submit')
      await flushPromises()
    }

    it.each([
      [['mfa_challenge', 'password_reset'], 'step-mfa'],
      [['password_reset'], 'step-password'],
      [['mfa_enrollment_required'], 'step-enroll'],
    ])('shows the step for pending %j', async (pending, testId) => {
      const wrapper = await mountWithSteps()

      await loginInto(wrapper, pending)

      expect(wrapper.find(`[data-testid="${testId}"]`).exists()).toBe(true)
      expect(wrapper.find('input[type="password"]').exists()).toBe(false)
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(mockPush).not.toHaveBeenCalled()
    })

    it('redirects when a step completes sign-in', async () => {
      mockRouteQuery.redirect = '/watchlists'
      const wrapper = await mountWithSteps()
      await loginInto(wrapper, ['mfa_challenge'])

      wrapper.findComponent({ name: 'MfaChallengeStep' }).vm.$emit('complete')
      await flushPromises()

      expect(mockPush).toHaveBeenCalledWith('/watchlists')
    })

    it('shows the next step after the current one finishes', async () => {
      const wrapper = await mountWithSteps()
      await loginInto(wrapper, ['mfa_challenge', 'password_reset'])

      useAuthStore().pendingSteps = ['password_reset']
      await flushPromises()

      expect(wrapper.find('[data-testid="step-password"]').exists()).toBe(true)
    })

    it('explains an unsupported step instead of leaving the user stuck', async () => {
      const wrapper = await mountWithSteps()

      await loginInto(wrapper, ['webauthn_challenge'])

      expect(wrapper.find('[role="alert"]').text()).toContain('cannot be completed in this app')
    })

    it('shows the sign-in notice at the password form', async () => {
      useAuthStore().signInNotice = 'Your sign-in session expired. Sign in again.'
      const wrapper = await mountWithSteps()

      expect(wrapper.find('[data-testid="sign-in-notice"]').text()).toBe(
        'Your sign-in session expired. Sign in again.',
      )
    })
  })

  describe('return from a provider sign-in', () => {
    // Answers the providers request with GitHub enabled and the sign-in state
    // request with the given result.
    function mockSignInState(result: unknown) {
      mockClient.GET.mockImplementation((async (path: string) => {
        if (path === '/auth/sign-in-state') return result
        return { data: { github: true, google: false, registration_mode: 'open' } }
      }) as any)
    }

    function signInState(pending: string[], methods: string[] | undefined, email: string) {
      return { data: { pending, methods, email }, error: undefined, response: { status: 200, ok: true } as Response }
    }

    function expiredSignIn() {
      return {
        data: undefined,
        error: {
          type: PROBLEM_PENDING_SESSION_INVALID,
          status: 401,
          detail: 'missing, invalid or expired pending token',
        },
        response: { status: 401, ok: false } as Response,
      }
    }

    it('restores the pending sign-in and shows its first step', async () => {
      mockRouteQuery.continue = '1'
      mockRouteQuery.redirect = '/watchlists'
      mockSignInState(signInState(['mfa_challenge', 'password_reset'], ['totp'], 'fed@example.com'))

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(mockClient.GET).toHaveBeenCalledWith('/auth/sign-in-state')
      expect(wrapper.find('[data-testid="step-mfa"]').exists()).toBe(true)
      expect(wrapper.find('input[type="password"]').exists()).toBe(false)
      expect(mockReplace).toHaveBeenCalledTimes(1)
      expect(mockReplace).toHaveBeenCalledWith({ query: { redirect: '/watchlists' } })
    })

    it('never renders the password form while the sign-in is being restored', async () => {
      mockRouteQuery.continue = '1'
      mockSignInState(new Promise(() => {}))

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })

      // DOM of the first render; any re-render the mount hook schedules has not run yet.
      expect(wrapper.find('input[type="email"]').exists()).toBe(false)
      expect(wrapper.find('input[type="password"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="resuming-sign-in"]').exists()).toBe(true)

      await flushPromises()

      expect(wrapper.find('input[type="email"]').exists()).toBe(false)
      expect(wrapper.find('input[type="password"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="resuming-sign-in"]').exists()).toBe(true)
    })

    it('announces the expiry notice by changing the text of a status region that is already rendered', async () => {
      mockRouteQuery.continue = '1'
      let answer: (value: unknown) => void = () => {}
      mockSignInState(new Promise((resolve) => (answer = resolve)))

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()
      const status = wrapper.find('[role="status"]')
      expect(status.exists()).toBe(true)
      expect(status.text()).toBe('Continuing sign-in...')

      answer(expiredSignIn())
      await flushPromises()

      const after = wrapper.find('[role="status"]')
      expect(after.element).toBe(status.element)
      expect(after.text()).toBe('Your sign-in session expired. Sign in again.')
      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
    })

    it('shows the restored email in the email-code challenge', async () => {
      mockRouteQuery.continue = '1'
      mockSignInState(signInState(['mfa_challenge'], ['email_otp'], 'fed@example.com'))

      const wrapper = mount(LoginView)
      await flushPromises()

      expect(wrapper.text()).toContain('We can email a 6-digit code to fed@example.com.')
    })

    it('puts the restored email in the forced-password step for password managers', async () => {
      mockRouteQuery.continue = '1'
      mockSignInState(signInState(['password_reset'], undefined, 'fed@example.com'))

      const wrapper = mount(LoginView)
      await flushPromises()

      const username = wrapper.find('input[autocomplete="username"]')
      expect((username.element as HTMLInputElement).value).toBe('fed@example.com')
    })

    it('shows the sign-in form and the expiry notice when the sign-in expired', async () => {
      mockRouteQuery.continue = '1'
      mockSignInState(expiredSignIn())

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="sign-in-notice"]').text()).toBe(
        'Your sign-in session expired. Sign in again.',
      )
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.findAll('button').some((b) => b.text().includes('GitHub'))).toBe(true)
      expect(mockReplace).toHaveBeenCalledWith({ query: {} })
    })

    it('shows the server detail at the sign-in form when restoring fails otherwise', async () => {
      mockRouteQuery.continue = '1'
      mockSignInState({
        data: undefined,
        error: { type: 'about:blank', status: 429, detail: 'too many requests — try again later' },
        response: { status: 429, ok: false } as Response,
      })

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="redirect-error"]').text()).toBe('too many requests — try again later')
      expect(wrapper.find('[data-testid="redirect-error"]').attributes('role')).toBe('alert')
    })

    it('explains a restore request that throws and still removes continue from the URL', async () => {
      mockRouteQuery.continue = '1'
      mockRouteQuery.redirect = '/watchlists'
      // A 200 whose body is not JSON makes the client's request reject.
      mockClient.GET.mockImplementation((async (path: string) => {
        if (path === '/auth/sign-in-state') throw new SyntaxError('Unexpected end of JSON input')
        return { data: { github: true, google: false, registration_mode: 'open' } }
      }) as any)

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="redirect-error"]').text()).toBe('Could not continue sign-in')
      expect(wrapper.find('[data-testid="sign-in-notice"]').exists()).toBe(false)
      expect(mockReplace).toHaveBeenCalledTimes(1)
      expect(mockReplace).toHaveBeenCalledWith({ query: { redirect: '/watchlists' } })
    })

    it('shows that the account is disabled and removes the error from the URL', async () => {
      mockRouteQuery.error = 'account_disabled'
      mockRouteQuery.redirect = '/watchlists'

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      const alert = wrapper.find('[data-testid="redirect-error"]')
      expect(alert.text()).toBe('This account is disabled.')
      expect(alert.attributes('role')).toBe('alert')
      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
      expect(mockClient.GET).not.toHaveBeenCalledWith('/auth/sign-in-state')
      expect(mockReplace).toHaveBeenCalledWith({ query: { redirect: '/watchlists' } })
    })

    it('clears the redirect error when the user signs in with a password', async () => {
      mockRouteQuery.error = 'account_disabled'
      const auth = useAuthStore()
      vi.spyOn(auth, 'login').mockResolvedValue({ success: false, error: 'Invalid email or password' })

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()
      await wrapper.find('input[type="email"]').setValue('other@example.com')
      await wrapper.find('input[type="password"]').setValue('secret123')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.find('[data-testid="redirect-error"]').exists()).toBe(false)
      expect(wrapper.find('#login-error').text()).toBe('Invalid email or password')
    })

    it.each([
      [{ continue: '0' }],
      [{ continue: 'true' }],
      [{ error: 'unknown_error' }],
      [{ continue: '0', error: 'unknown_error' }],
    ])('ignores the unrecognised parameters %j and removes them from the URL', async (params) => {
      mockRouteQuery = { ...params, redirect: '/watchlists' }

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(mockClient.GET).not.toHaveBeenCalledWith('/auth/sign-in-state')
      expect(wrapper.find('[data-testid="redirect-error"]').exists()).toBe(false)
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(wrapper.find('input[type="password"]').exists()).toBe(true)
      expect(mockReplace).toHaveBeenCalledTimes(1)
      expect(mockReplace).toHaveBeenCalledWith({ query: { redirect: '/watchlists' } })
    })

    it('neither restores a sign-in nor changes the URL without either parameter', async () => {
      mockRouteQuery.redirect = '/watchlists'

      const wrapper = mount(LoginView, { global: { stubs: stepStubs } })
      await flushPromises()

      expect(mockClient.GET).toHaveBeenCalledWith('/auth/providers')
      expect(mockClient.GET).not.toHaveBeenCalledWith('/auth/sign-in-state')
      expect(mockReplace).not.toHaveBeenCalled()
      expect(wrapper.find('[data-testid="redirect-error"]').exists()).toBe(false)
    })
  })
})
