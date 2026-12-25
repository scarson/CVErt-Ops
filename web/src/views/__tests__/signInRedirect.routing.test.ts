// ABOUTME: Tests that the page a user asked for survives every way of signing in, against the real router and API client.
// ABOUTME: Covers GitHub and Google sign-in with and without remaining steps, registration, and targets outside the app.

import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createRouter, createWebHistory, RouterView, type Router } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { json, problemResponse, resetApiServer, respondTo } from '@/__tests__/apiServer'
import { makeOrg, makeUser } from '@/__tests__/fixtures'
import { authGuard, routes } from '@/router'
import LoginView from '@/views/LoginView.vue'

// Routes load their views lazily; loading them here keeps that out of each test's timeout.
await Promise.all(
  routes.map((route) =>
    typeof route.component === 'function' ? (route.component as () => Promise<unknown>)() : null,
  ),
)

let wrapper: VueWrapper | undefined
let router: Router
const locationDescriptor = Object.getOwnPropertyDescriptor(window, 'location')!

function restoreLocation() {
  Object.defineProperty(window, 'location', locationDescriptor)
}

// Loads the app at an address, as the browser does on arrival from another site:
// nothing the previous page held in memory is left.
async function openApp(path: string) {
  wrapper?.unmount()
  restoreLocation()
  setActivePinia(createPinia())
  window.history.replaceState(null, '', path)
  router = createRouter({ history: createWebHistory(), routes })
  router.beforeEach(authGuard)
  wrapper = mount(RouterView, { global: { plugins: [router] } })
  await router.isReady()
  await flushPromises()
  return wrapper
}

// Presses a button that leaves the app, and returns the address it leaves for.
async function leaveBy(view: VueWrapper, label: string) {
  let address = ''
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: {
      set href(value: string) {
        address = value
      },
    },
  })
  await view.findAll('button').find((b) => b.text() === label)!.trigger('click')
  restoreLocation()
  return address
}

function signedIn() {
  respondTo('GET /auth/me', () => json(makeUser({ orgs: [makeOrg()] })))
}

function signedOut() {
  respondTo('GET /auth/me', () => problemResponse(401))
}

async function followLink(view: VueWrapper, label: string) {
  await view.findAll('a').find((a) => a.text() === label)!.trigger('click')
  await flushPromises()
}

async function register(page: string, orgs: ReturnType<typeof makeOrg>[]) {
  const view = await openApp(page)
  respondTo('POST /auth/register', () => json({ user_id: 'u1' }, 201))
  respondTo('POST /auth/login', () => json({}))
  respondTo('GET /auth/me', () => json(makeUser({ orgs })))
  await view.get('#email').setValue('new@example.com')
  await view.get('#password').setValue('a-long-password-1')
  await view.get('#confirm-password').setValue('a-long-password-1')
  await view.get('form').trigger('submit')
  await flushPromises()
}

const currentPath = () => router.currentRoute.value.fullPath

describe('the page asked for before signing in', () => {
  beforeEach(() => {
    resetApiServer()
    localStorage.clear()
    sessionStorage.clear()
    signedOut()
    respondTo('POST /auth/refresh', () => problemResponse(401))
    respondTo('GET /auth/providers', () => json({ github: true, google: true, registration_mode: 'open' }))
    respondTo('GET /auth/invitations/token-1', () =>
      json({ org_name: 'Acme', role: 'member', expires_at: '2027-01-01T00:00:00Z' }),
    )
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
    restoreLocation()
  })

  it.each([
    ['/login', 'GitHub', '/api/v1/auth/oauth/github'],
    ['/login', 'Google', '/api/v1/auth/oauth/google'],
    ['/register', 'GitHub', '/api/v1/auth/oauth/github'],
    ['/register', 'Google', '/api/v1/auth/oauth/google'],
  ])('opens after signing in from %s with %s', async (page, provider, start) => {
    const view = await openApp(`${page}?redirect=/invitations/token-1`)
    expect(await leaveBy(view, provider)).toBe(start)

    // The server sends a completed provider sign-in to the root.
    signedIn()
    await openApp('/')
    expect(currentPath()).toBe('/invitations/token-1')

    // It opens once: the root leads to its usual page again.
    await openApp('/')
    expect(router.currentRoute.value.name).toBe('cve-search')
  })

  it('opens after a provider sign-in that still had a step to complete', async () => {
    await leaveBy(await openApp('/login?redirect=/invitations/token-1'), 'GitHub')

    respondTo('GET /auth/sign-in-state', () =>
      json({ pending: ['mfa_challenge'], methods: ['totp'], email: 'test@example.com' }),
    )
    respondTo('POST /auth/mfa/challenge', () => json({}))
    const view = await openApp('/login?continue=1')
    expect(router.currentRoute.value.query).toEqual({ redirect: '/invitations/token-1' })

    signedIn()
    respondTo('POST /auth/mfa/verify', () => json({ pending: [] }))
    await view.get('input[autocomplete="one-time-code"]').setValue('123456')
    await view.get('form').trigger('submit')
    await flushPromises()
    expect(currentPath()).toBe('/invitations/token-1')
  })

  it('stays with the login page when the provider sign-in was refused', async () => {
    await leaveBy(await openApp('/login?redirect=/invitations/token-1'), 'GitHub')
    const view = await openApp('/login?error=account_disabled')

    expect(view.get('[data-testid="redirect-error"]').text()).toBe('This account is disabled.')
    expect(router.currentRoute.value.query).toEqual({ redirect: '/invitations/token-1' })
  })

  it('is forgotten when the provider sign-in was abandoned for another visit to the login page', async () => {
    await leaveBy(await openApp('/login?redirect=/invitations/token-1'), 'GitHub')
    await openApp('/login')

    signedIn()
    await openApp('/')
    expect(router.currentRoute.value.name).toBe('cve-search')
  })

  // The browser's Back button can restore the page as it was left, without loading it again.
  it.each([
    ['/login', ['#email', '#password']],
    ['/register', ['#email', '#password', '#confirm-password']],
  ])('is forgotten when a password sign-in on %s follows an abandoned provider sign-in', async (page, fields) => {
    const view = await openApp(`${page}?redirect=/invitations/token-1`)
    await leaveBy(view, 'GitHub')

    respondTo('POST /auth/register', () => json({ user_id: 'u1' }, 201))
    respondTo('POST /auth/login', () => json({}))
    signedIn()
    for (const field of fields) {
      await view.get(field).setValue(field === '#email' ? 'test@example.com' : 'a-long-password-1')
    }
    await view.get('form').trigger('submit')
    await flushPromises()
    expect(currentPath()).toBe('/invitations/token-1')

    await openApp('/')
    expect(router.currentRoute.value.name).toBe('cve-search')
  })

  it('is replaced by a later provider sign-in that asked for no page', async () => {
    await leaveBy(await openApp('/register?redirect=/invitations/token-1'), 'GitHub')
    await leaveBy(await openApp('/register'), 'Google')

    signedIn()
    await openApp('/')
    expect(router.currentRoute.value.name).toBe('cve-search')
  })

  it('follows the links to registration and back', async () => {
    const redirect = '/invitations/token-1?from=mail&x=1'
    const view = await openApp(`/login?redirect=${encodeURIComponent(redirect)}`)

    await followLink(view, 'Register')
    expect(router.currentRoute.value.name).toBe('register')
    expect(router.currentRoute.value.query).toEqual({ redirect })

    await followLink(view, 'Log in')
    expect(router.currentRoute.value.name).toBe('login')
    expect(router.currentRoute.value.query).toEqual({ redirect })
  })

  it('opens after registering', async () => {
    await register('/register?redirect=/invitations/token-1', [])
    expect(currentPath()).toBe('/invitations/token-1')
  })

  // The server gives an organization to the first user of an installation.
  it.each([
    ['the app', 'with', [makeOrg()], 'cve-search'],
    ['the creation of an organization', 'without', [], 'create-org'],
  ])('is %s for a new user %s an organization who asked for none', async (_page, _with, orgs, name) => {
    await register('/register', orgs)
    expect(router.currentRoute.value.name).toBe(name)
  })

  // The router resolves every target as a path of the app, whatever it looks like.
  describe('outside the app', () => {
    const origin = window.location.origin
    const outside = ['https://evil.example/x', '//evil.example/x', '/\\evil.example', 'javascript:alert(1)']

    it.each(outside)('never leaves the app after a provider sign-in: %s', async (target) => {
      await leaveBy(await openApp(`/login?redirect=${encodeURIComponent(target)}`), 'GitHub')
      signedIn()
      await openApp('/')

      expect(window.location.origin).toBe(origin)
      expect(router.currentRoute.value.name).toBe('not-found')
    })

    it.each(outside)('never leaves the app after a password sign-in: %s', async (target) => {
      const view = await openApp(`/login?redirect=${encodeURIComponent(target)}`)
      respondTo('POST /auth/login', () => json({}))
      signedIn()
      await view.get('#email').setValue('test@example.com')
      await view.get('#password').setValue('a-long-password-1')
      await view.get('form').trigger('submit')
      await flushPromises()

      expect(view.findComponent(LoginView).exists()).toBe(false)
      expect(window.location.origin).toBe(origin)
      expect(router.currentRoute.value.name).toBe('not-found')
    })

    it.each(outside)('never leaves the app when already signed in: %s', async (target) => {
      signedIn()
      await openApp(`/login?redirect=${encodeURIComponent(target)}`)

      expect(window.location.origin).toBe(origin)
      expect(router.currentRoute.value.name).toBe('not-found')
    })
  })
})
