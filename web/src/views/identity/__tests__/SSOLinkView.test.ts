// ABOUTME: Tests for the page where a member links their account to an identity at an SSO provider.
// ABOUTME: Covers what it says before linking, the confirmation it asks for, refusals, and what the callback reports.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { cleanupPortals, clickTestId, findTestId } from '@/__tests__/dom'
import { makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { bodyQuery, confirmPassword } from '@/__tests__/passwordDialog'
import {
  PROBLEM_INVALID_PASSWORD,
  PROBLEM_ORG_SUSPENDED,
  PROBLEM_RECENT_SIGN_IN_REQUIRED,
} from '@/lib/api/problems'
import { authGuard, routes } from '@/router'
import { useAuthStore } from '@/stores/auth'
// Loaded here, so that the routes' lazy imports resolve at once.
import '@/views/LoginView.vue'
import '@/views/identity/SSOLinkView.vue'

enableAutoUnmount(afterEach)

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import client from '@/lib/api/client'

const mockGET = vi.mocked(client.GET)
const mockPOST = vi.mocked(client.POST)

const ISSUER = 'https://idp.acme.example/realm'
const AUTHORIZATION_URL = 'https://idp.acme.example/authorize?state=s'

function connection(overrides: Record<string, unknown> = {}) {
  return {
    org_name: 'Acme',
    display_name: 'Acme IdP',
    issuer_url: ISSUER,
    enabled: true,
    links: [],
    ...overrides,
  }
}
const linked = { email: 'me@idp.acme.example', linked_at: '2026-12-01T12:00:00Z' }

// Vitest installs window.location as an accessor, so the descriptor is put back.
const locationDescriptor = Object.getOwnPropertyDescriptor(window, 'location')!
let sentTo: string[] = []

function signIn(hasPassword = true) {
  const auth = useAuthStore()
  auth.user = makeUser({
    has_password: hasPassword,
    orgs: [makeOrg({ org_id: 'org-9', name: 'Other' })],
  })
  auth.activeOrgId = 'org-9'
  auth.sessionChecked = true
}

async function open(path = '/orgs/org-1/sso/link') {
  const router = createRouter({ history: createMemoryHistory(), routes })
  router.beforeEach(authGuard)
  await router.push(path)
  await router.isReady()
  const wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [router] } })
  await flushPromises()
  return { wrapper, router }
}

const start = () => clickTestId('sso-link-start').then(flushPromises)
const alertText = () => bodyQuery('[role="alert"]')?.textContent?.trim()

describe('SSOLinkView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
    signIn()
    mockGET.mockResolvedValue(ok(connection()))
    sentTo = []
    const place = {
      origin: 'http://localhost:3000',
      get href() {
        return ''
      },
      set href(to: string) {
        sentTo.push(to)
      },
    }
    Object.defineProperty(window, 'location', { configurable: true, value: place })
  })
  afterEach(() => {
    Object.defineProperty(window, 'location', locationDescriptor)
    cleanupPortals()
  })

  it('names the organization of the address and its provider, says what linking gives, and starts nothing', async () => {
    const { wrapper } = await open()

    expect(mockGET).toHaveBeenCalledExactlyOnceWith('/orgs/{org_id}/sso/link', {
      params: { path: { org_id: 'org-1' } },
    })
    expect(findTestId('sso-link-org')?.textContent).toBe('Acme')
    expect(findTestId('sso-link-issuer')?.textContent).toBe(ISSUER)
    expect(wrapper.text()).toContain('Whoever runs this identity provider can sign in as you.')
    expect(wrapper.text().replace(/\s+/g, ' ')).toContain(
      'every organization you belong to, not only Acme',
    )
    expect(wrapper.text()).toContain('None.')
    expect(mockPOST).not.toHaveBeenCalled()
    expect(sentTo).toEqual([])
    expect(useAuthStore().activeOrgId).toBe('org-9')
  })

  it('names the account that the provider will be able to sign in to', async () => {
    useAuthStore().user = makeUser({ email: 'member@acme.example' })
    await open()
    expect(findTestId('sso-link-user')?.textContent).toBe('member@acme.example')

    await start()
    expect(document.body.textContent).toContain('sign in as member@acme.example')
  })

  it('asks for the password, then sends the browser to the provider', async () => {
    await open()
    await start()
    expect(mockPOST).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain(`${ISSUER} will then be able to sign in as test@example.com`)

    mockPOST.mockResolvedValueOnce(ok({ authorization_url: AUTHORIZATION_URL }))
    await confirmPassword('my-password')

    expect(mockPOST).toHaveBeenCalledExactlyOnceWith('/orgs/{org_id}/sso/link', {
      params: { path: { org_id: 'org-1' } },
      body: { issuer_url: ISSUER, current_password: 'my-password' },
    })
    expect(sentTo).toEqual([AUTHORIZATION_URL])
  })

  const startButton = () => findTestId('sso-link-start') as HTMLButtonElement

  it('can be used again when the browser comes back to it from the provider', async () => {
    await open()
    await start()
    mockPOST.mockResolvedValue(ok({ authorization_url: AUTHORIZATION_URL }))
    await confirmPassword('my-password')
    expect(startButton().disabled).toBe(true)

    // The back button can show the page as it was left, without loading it again.
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
    await flushPromises()
    expect(bodyQuery('#confirm-current-password')).toBeNull()
    expect(startButton().disabled).toBe(false)
    await start()
    await confirmPassword('my-password')
    expect(sentTo).toEqual([AUTHORIZATION_URL, AUTHORIZATION_URL])
  })

  it('keeps the dialog open for a wrong password', async () => {
    await open()
    await start()
    mockPOST.mockResolvedValueOnce(
      problem(401, PROBLEM_INVALID_PASSWORD, 'current password incorrect'),
    )
    await confirmPassword('wrong')

    expect(bodyQuery('#password-confirm-error')?.textContent?.trim()).toBe(
      'Your password is not correct.',
    )
    expect(sentTo).toEqual([])
  })

  it('sends no password for an account that has none', async () => {
    signIn(false)
    const { wrapper } = await open()
    expect(wrapper.text()).toContain('within 10 minutes of signing in')
    mockPOST.mockResolvedValueOnce(ok({ authorization_url: AUTHORIZATION_URL }))
    await start()

    expect(bodyQuery('#confirm-current-password')).toBeNull()
    expect(mockPOST.mock.calls[0]![1]).toMatchObject({ body: { issuer_url: ISSUER } })
    expect(JSON.stringify(mockPOST.mock.calls[0])).not.toContain('current_password')
    expect(sentTo).toEqual([AUTHORIZATION_URL])
  })

  it('offers to sign in again when the sign-in is too old, and comes back to this page', async () => {
    signIn(false)
    const { router } = await open()
    mockPOST.mockResolvedValueOnce(problem(403, PROBLEM_RECENT_SIGN_IN_REQUIRED, 'sign in again'))
    await start()
    expect(findTestId('sso-link-start')).toBeNull()
    expect(document.activeElement?.textContent).toContain('You signed in more than 10 minutes ago')

    mockPOST.mockResolvedValueOnce(ok(undefined))
    mockGET.mockResolvedValue(problem(401, undefined, 'unauthorized'))
    const arrived = new Promise((resolve) => router.afterEach((to) => resolve(to.name)))
    await clickTestId('sign-in-again')
    expect(await arrived).toBe('login')
    expect(router.currentRoute.value.query.redirect).toBe('/orgs/org-1/sso/link')
    expect(useAuthStore().signInNotice).toBe('Sign in again to link your account.')
  })

  it('shows the connection again when its provider changed meanwhile', async () => {
    await open()
    await start()
    mockPOST.mockResolvedValueOnce(problem(409, undefined, 'another issuer'))
    mockGET.mockResolvedValue(ok(connection({ issuer_url: 'https://other.example' })))
    await confirmPassword('my-password')

    expect(bodyQuery('#confirm-current-password')).toBeNull()
    expect(findTestId('sso-link-issuer')?.textContent).toBe('https://other.example')
    expect(alertText()).toContain('The identity provider has changed.')
    expect(document.activeElement).toBe(bodyQuery('[role="alert"]'))
    expect(sentTo).toEqual([])
  })

  it('does not open an address that is no web page', async () => {
    signIn(false)
    await open()
    mockPOST.mockResolvedValueOnce(ok({ authorization_url: 'javascript:alert(1)//' }))
    await start()

    expect(sentTo).toEqual([])
    expect(alertText()).toBe('Linking could not be started')
  })

  it('offers no link for a disabled connection', async () => {
    mockGET.mockResolvedValue(ok(connection({ enabled: false })))
    await open()

    expect(findTestId('sso-link-start')).toBeNull()
    expect(findTestId('sso-link-disabled')?.textContent).toContain('This connection is disabled')
  })

  it.each([
    [problem(404, undefined, 'none'), 'This organization has no single sign-on connection.'],
    [problem(403, undefined, 'forbidden'), 'You do not have permission to do this.'],
    [
      problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'),
      'This organization is suspended.',
    ],
    [problem(500, undefined, 'internal error'), 'Could not load the single sign-on connection'],
  ])('says why there is nothing to link to', async (answer, text) => {
    mockGET.mockResolvedValue(answer)
    const { wrapper } = await open()

    expect(wrapper.text()).toContain(text)
    expect(findTestId('sso-link-start')).toBeNull()
  })

  describe('after the provider', () => {
    it('says that the account is linked and lists the identity', async () => {
      mockGET.mockResolvedValue(ok(connection({ links: [linked] })))
      await open('/orgs/org-1/sso/link?outcome=linked')

      const outcome = findTestId('sso-link-outcome')
      expect(outcome?.textContent?.trim()).toBe('Your account is linked.')
      expect(outcome?.getAttribute('role')).toBe('status')
      expect(findTestId('sso-link-list')?.textContent).toContain(linked.email)
    })

    it('lists an identity that the provider gave without an address', async () => {
      mockGET.mockResolvedValue(ok(connection({ links: [{ ...linked, email: '' }] })))
      await open('/orgs/org-1/sso/link?outcome=linked')
      expect(findTestId('sso-link-list')?.textContent).toContain(
        'An identity without an email address',
      )
    })

    it('claims no link that the server does not list', async () => {
      await open('/orgs/org-1/sso/link?outcome=linked')
      expect(findTestId('sso-link-outcome')).toBeNull()
    })

    it.each([
      ['session', 'your session changed or was renewed'],
      ['taken', 'belongs to another CVErt Ops account'],
      ['changed', 'the identity provider of this connection has changed'],
    ])('says why it was not linked: %s', async (outcome, text) => {
      await open(`/orgs/org-1/sso/link?outcome=${outcome}`)
      expect(alertText()).toContain('Your account was not linked')
      expect(alertText()).toContain(text)
      expect(findTestId('sso-link-start')).not.toBeNull()
    })

    it('shows nothing for a value it does not know', async () => {
      await open('/orgs/org-1/sso/link?outcome=%3Cb%3Ehello%3C%2Fb%3E')
      expect(findTestId('sso-link-outcome')).toBeNull()
      expect(document.body.textContent).not.toContain('hello')
    })
  })

  it('leads a signed-out member through the login page and back', async () => {
    useAuthStore().user = null
    useAuthStore().sessionChecked = false
    mockGET.mockResolvedValue(problem(401, undefined, 'unauthorized'))
    const { router } = await open()
    expect(router.currentRoute.value).toMatchObject({
      name: 'login',
      query: { redirect: '/orgs/org-1/sso/link' },
    })
  })
})
