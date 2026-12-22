// ABOUTME: Tests the login page's last sign-in step against the real step components, router, store and API client.
// ABOUTME: Completing it must open the page asked for, although the store clears the step before the user has left it.

import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import { makeOrg, makeUser } from '@/__tests__/fixtures'
import { authGuard, routes } from '@/router'
import { useAuthStore } from '@/stores/auth'

// Routes load their views lazily; loading them here keeps that out of each test's timeout.
await Promise.all(
  routes.map((route) =>
    typeof route.component === 'function' ? (route.component as () => Promise<unknown>)() : null,
  ),
)

describe('LoginView with a router', () => {
  let wrapper: VueWrapper
  let loadUser: () => void

  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    resetApiServer()
    respondTo('GET /auth/me', () => problemResponse(401))
    respondTo('POST /auth/refresh', () => problemResponse(401))
    respondTo('GET /auth/providers', () => json({ github: false, google: false, registration_mode: 'open' }))
    respondTo('POST /auth/mfa/challenge', () => json({}))
  })

  afterEach(() => wrapper.unmount())

  // Signs in with a password that leaves one step, and holds back the answer
  // that loads the user until loadUser is called.
  async function signInUpTo(step: string) {
    const router = createRouter({ history: createMemoryHistory(), routes })
    router.beforeEach(authGuard)
    await router.push('/login?redirect=/settings/account')
    wrapper = mount(RouterView, { global: { plugins: [router] } })
    await flushPromises()

    respondTo('POST /auth/login', () => json({ pending: [step], methods: ['totp'] }))
    await wrapper.get('#email').setValue('test@example.com')
    await wrapper.get('#password').setValue('a-long-password-1')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    respondTo(
      'GET /auth/me',
      () =>
        new Promise((resolve) => {
          loadUser = () => resolve(json(makeUser({ orgs: [makeOrg()] })))
        }),
    )
    return router
  }

  async function submitStep(values: Record<string, string>) {
    for (const [selector, value] of Object.entries(values)) {
      await wrapper.get(selector).setValue(value)
    }
    await wrapper.get('form').trigger('submit')
    await flushPromises()
  }

  it('opens the page asked for after a verification code', async () => {
    const router = await signInUpTo('mfa_challenge')
    respondTo('POST /auth/mfa/verify', () => json({ pending: [] }))
    await submitStep({ 'input[autocomplete="one-time-code"]': '123456' })

    // The step stays until the user is loaded: the password form would look like a failure.
    expect(wrapper.text()).toContain('Two-factor authentication')
    expect(wrapper.find('#password').exists()).toBe(false)

    loadUser()
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/settings/account')
  })

  it('does not return to the password form while the page asked for loads', async () => {
    const router = await signInUpTo('mfa_challenge')
    respondTo('POST /auth/mfa/verify', () => json({ pending: [] }))
    await submitStep({ 'input[autocomplete="one-time-code"]': '123456' })
    let pageLoaded: () => void = () => {}
    router.beforeResolve(() => new Promise<void>((resolve) => (pageLoaded = resolve)))

    loadUser()
    await flushPromises()
    expect(router.currentRoute.value.name).toBe('login')
    expect(wrapper.find('#password').exists()).toBe(false)
    expect(wrapper.get('[data-testid="sign-in-status"]').text()).toBe('Signed in. Opening the page...')

    pageLoaded()
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/settings/account')
  })

  it('opens the page asked for after a forced password change', async () => {
    const router = await signInUpTo('password_reset')
    respondTo('POST /auth/change-password', () => json({}))
    const fields = wrapper.findAll('input[type="password"]').map((input) => `#${input.attributes('id')}`)
    await submitStep(Object.fromEntries(fields.map((selector) => [selector, 'a-new-password-1234'])))
    expect(requestsTo('POST /auth/change-password')).toHaveLength(1)

    loadUser()
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/settings/account')
  })

  it('opens the page asked for after a required enrollment', async () => {
    const router = await signInUpTo('mfa_enrollment_required')
    respondTo('POST /auth/mfa/email-otp/setup', () => json({}))
    respondTo('POST /auth/mfa/email-otp/confirm', () => json({ recovery_codes: ['abcde-12345'] }))
    await wrapper.get('[data-testid="enroll-email_otp"]').trigger('click')
    await flushPromises()
    await submitStep({ '#enroll-code': '123456' })
    await wrapper.get('#recovery-codes-saved').setValue(true)
    await wrapper.get('[data-testid="recovery-codes-done"]').trigger('click')
    await flushPromises()

    loadUser()
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/settings/account')
  })

  it.each([
    ['the server fails', () => problemResponse(500)],
    ['the answer cannot be read', () => new Response('<h1>Bad gateway</h1>', { status: 200 })],
  ])('says so on the password form when %s while loading the user', async (_, answer) => {
    const router = await signInUpTo('mfa_challenge')
    respondTo('POST /auth/mfa/verify', () => json({ pending: [] }))
    respondTo('GET /auth/me', answer)
    await submitStep({ 'input[autocomplete="one-time-code"]': '123456' })

    expect(wrapper.find('#password').exists()).toBe(true)
    expect(wrapper.get('[data-testid="sign-in-status"]').text()).toBe(
      'Sign-in could not be completed. Sign in again.',
    )

    // Signing in again clears the message and still opens the page asked for.
    respondTo('POST /auth/login', () => json({}))
    respondTo('GET /auth/me', () => json(makeUser({ orgs: [makeOrg()] })))
    await submitStep({ '#email': 'test@example.com', '#password': 'a-long-password-1' })
    expect(useAuthStore().signInNotice).toBe('')
    expect(router.currentRoute.value.fullPath).toBe('/settings/account')
  })
})
