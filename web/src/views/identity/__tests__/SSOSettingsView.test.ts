// ABOUTME: Tests for the single sign-on settings page.
// ABOUTME: Covers page states, set-up, edits, the write-only client secret, domains, links and deletion.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  loseFocus,
  setInputValue,
} from '@/__tests__/dom'
import { makeOrg, makeSSO, makeSSODomain, makeUser, ok, problem } from '@/__tests__/fixtures'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_TIER_LIMIT } from '@/lib/api/problems'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockPUT = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    PUT: (...args: unknown[]) => mockPUT(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

vi.mock('vue-router', async () => ({
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

import SSOSettingsView from '@/views/identity/SSOSettingsView.vue'

const PATH = '/orgs/{org_id}/sso'
const SECRET = 'idp-client-secret-value'
const notConfigured = () => problem(404, undefined, 'no SSO connection')

let wrapper: VueWrapper

async function mountPage(role = 'owner') {
  const auth = useAuthStore()
  auth.user = makeUser({ orgs: [makeOrg({ role }), makeOrg({ org_id: 'org-2', role })] })
  auth.setActiveOrg('org-1')
  wrapper = mount(SSOSettingsView, { attachTo: document.body })
  await flushPromises()
}

async function mountWith(connection: ReturnType<typeof makeSSO>) {
  mockGET.mockResolvedValue(ok(connection))
  await mountPage()
}

const text = (id: string) => findTestId(id)?.textContent?.trim()

async function setChecked(id: string, checked: boolean) {
  const input = getInput(id)
  if (input.checked !== checked) input.click()
}

async function submit(form: string) {
  await wrapper.get(`[data-testid="${form}"]`).trigger('submit')
  await flushPromises()
}

const listed = (...domains: string[]) => domains.map((domain) => makeSSODomain({ domain }))
const saveConnection = () => submit('sso-form')
const saveDomains = () => submit('sso-domains-form')

async function confirm() {
  await clickTestId('confirm-action')
  await flushPromises()
}

async function fillSetUp() {
  await setInputValue('sso-display-name', ' Acme SSO ')
  await setInputValue('sso-issuer-url', ' https://idp.example.com ')
  await setInputValue('sso-client-id', ' cvert-ops ')
  await setInputValue('sso-client-secret', SECRET)
}

// Leaves the request open until the test answers it.
function hold(method: typeof mockPATCH) {
  let resolve!: (result: unknown) => void
  method.mockImplementationOnce(() => new Promise((r) => (resolve = r)))
  return (result: unknown) => {
    resolve(result)
    return flushPromises()
  }
}

describe('SSOSettingsView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.resetAllMocks()
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe('page states', () => {
    it('shows the heading and that it is loading', async () => {
      mockGET.mockReturnValue(new Promise(() => {}))
      await mountPage()

      expect(wrapper.get('h1').text()).toBe('Single Sign-On')
      expect(wrapper.text()).toContain('Loading single sign-on settings...')
      expect(mockGET).toHaveBeenCalledWith(PATH, {
        params: { path: { org_id: 'org-1' } },
        signal: expect.any(AbortSignal),
      })
    })

    it('shows a failed load and asks again', async () => {
      mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
      mockGET.mockResolvedValueOnce(ok(makeSSO()))
      await mountPage()
      expect(wrapper.get('[role="alert"]').text()).toBe(
        'Failed to load single sign-on settings. Please try again.',
      )
      expect(findTestId('sso-form')).toBeNull()

      await clickTestId('retry')
      await flushPromises()
      expect(getInput('sso-display-name').value).toBe('Acme SSO')
    })

    it('shows the server text of a tier without SSO, and no form', async () => {
      mockGET.mockResolvedValue(problem(403, PROBLEM_TIER_LIMIT, 'SSO requires enterprise tier'))
      await mountPage()

      expect(wrapper.text()).toContain('SSO requires enterprise tier')
      expect(findTestId('sso-form')).toBeNull()
    })

    it('shows a suspended organization, and no form', async () => {
      mockGET.mockResolvedValue(problem(403, PROBLEM_ORG_SUSPENDED, 'this organization is suspended'))
      await mountPage()

      expect(wrapper.text()).toContain('Organization suspended')
      expect(findTestId('sso-form')).toBeNull()
    })

    it.each(['admin', 'member', 'viewer'])('refuses %s without a request', async (role) => {
      await mountPage(role)

      expect(wrapper.get('h1').text()).toBe('Single Sign-On')
      expect(wrapper.text()).toContain('This page needs the owner role or higher.')
      expect(findTestId('sso-form')).toBeNull()
      expect(mockGET).not.toHaveBeenCalled()
    })

    it('loads the settings of the other organization after a switch', async () => {
      mockGET.mockResolvedValueOnce(ok(makeSSO()))
      mockGET.mockResolvedValueOnce(ok(makeSSO({ id: 'sso-2', org_id: 'org-2', display_name: 'Globex' })))
      await mountPage()
      await setInputValue('sso-client-secret', SECRET)
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expect(mockGET).toHaveBeenCalledTimes(2)
      expect(mockGET.mock.lastCall![1]).toMatchObject({ params: { path: { org_id: 'org-2' } } })
      expect(getInput('sso-display-name').value).toBe('Globex')
      expect(getInput('sso-client-secret').value).toBe('')
      expect(getInput('sso-redirect-sign-in').value).toContain('/auth/oidc/org-2/callback')
      expect(getInput('sso-redirect-link').value).toContain('/auth/oidc/org-2/link-callback')
    })

    it('drops the answer to a save that arrives after a switch', async () => {
      mockGET.mockResolvedValueOnce(ok(makeSSO()))
      mockGET.mockResolvedValueOnce(ok(makeSSO({ id: 'sso-2', org_id: 'org-2', display_name: 'Globex' })))
      const answer = hold(mockPATCH)
      await mountPage()
      await setInputValue('sso-display-name', 'Renamed')
      await saveConnection()
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await answer(ok(makeSSO({ display_name: 'Renamed' })))

      expect(getInput('sso-display-name').value).toBe('Globex')
    })
  })

  describe('set-up', () => {
    beforeEach(async () => {
      mockGET.mockResolvedValue(notConfigured())
      await mountPage()
    })

    it('shows the form outside the live region', () => {
      expect(wrapper.text()).toContain('Single sign-on is not set up')
      const form = wrapper.get('[data-testid="sso-form"]').element
      expect(form.closest('[aria-live]')).toBeNull()
      expect(getInput('sso-scopes').value).toBe('openid profile email')
      expect(getInput('sso-enabled').checked).toBe(false)
      expect(findTestId('sso-delete')).toBeNull()
      expect(findTestId('sso-domains-form')).toBeNull()
    })

    it('shows the redirect URIs to register', () => {
      const origin = window.location.origin
      expect(getInput('sso-redirect-sign-in').value).toBe(`${origin}/api/v1/auth/oidc/org-1/callback`)
      expect(getInput('sso-redirect-link').value).toBe(`${origin}/api/v1/auth/oidc/org-1/link-callback`)
      expect(wrapper.text()).toContain('EXTERNAL_URL')
    })

    it('creates the connection and shows its settings', async () => {
      mockPOST.mockResolvedValue(ok(makeSSO({ enabled: false, domains: [] })))
      await fillSetUp()
      await saveConnection()

      expect(mockPOST).toHaveBeenCalledExactlyOnceWith(PATH, {
        params: { path: { org_id: 'org-1' } },
        body: {
          display_name: 'Acme SSO',
          issuer_url: 'https://idp.example.com',
          client_id: 'cvert-ops',
          client_secret: SECRET,
          scopes: ['openid', 'profile', 'email'],
          enabled: false,
        },
      })
      expect(findTestId('sso-domains-form')).not.toBeNull()
      expect(getInput('sso-client-secret').value).toBe('')
      expect(text('page-notice')).toBe('Single sign-on is set up.')
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it('asks for every value and sends nothing without them', async () => {
      await saveConnection()

      for (const id of ['sso-display-name', 'sso-issuer-url', 'sso-client-id', 'sso-client-secret']) {
        const input = getInput(id)
        expect(input.getAttribute('aria-invalid')).toBe('true')
        const error = document.getElementById(input.getAttribute('aria-describedby')!.split(' ')[0]!)
        expect(error!.textContent).toMatch(/^Enter /)
      }
      expect(document.activeElement).toBe(getInput('sso-display-name'))
      expect(mockPOST).not.toHaveBeenCalled()
    })

    it('drops each message once its field is valid', async () => {
      await saveConnection()
      await setInputValue('sso-display-name', 'Acme SSO')
      await setInputValue('sso-issuer-url', 'idp.example.com')
      await flushPromises()
      expect(findTestId('sso-display-name-error')).toBeNull()
      expect(text('sso-issuer-url-error')).toContain('full address')
      expect(text('sso-client-id-error')).toBe('Enter the client ID.')

      await fillSetUp()
      await flushPromises()
      expect(bodyText()).not.toContain('Enter ')
      expect(wrapper.find('[aria-invalid="true"]').exists()).toBe(false)
    })

    it('refuses a value over the limit of the server, and does not cut it', async () => {
      await fillSetUp()
      await setInputValue('sso-issuer-url', `https://idp.example.com/${'a'.repeat(2025)}`)
      await setInputValue('sso-client-id', 'a'.repeat(256))
      await setInputValue('sso-client-secret', 'a'.repeat(1025))
      await saveConnection()

      expect(text('sso-issuer-url-error')).toBe('Use at most 2048 characters.')
      expect(text('sso-client-id-error')).toBe('Use at most 255 characters.')
      expect(text('sso-client-secret-error')).toBe('Use at most 1024 characters.')
      expect(mockPOST).not.toHaveBeenCalled()

      mockPOST.mockResolvedValueOnce(ok(makeSSO()))
      await setInputValue('sso-issuer-url', `https://idp.example.com/${'a'.repeat(2024)}`)
      await setInputValue('sso-client-id', 'a'.repeat(255))
      await setInputValue('sso-client-secret', 'a'.repeat(1024))
      await saveConnection()
      expect(mockPOST).toHaveBeenCalledOnce()
    })

    it('refuses scopes without openid', async () => {
      await fillSetUp()
      await setInputValue('sso-scopes', 'profile email')
      await saveConnection()

      expect(text('sso-scopes-error')).toContain('openid')
      expect(document.activeElement).toBe(getInput('sso-scopes'))
      expect(mockPOST).not.toHaveBeenCalled()
    })

    it.each(['idp.example.com', 'https://', 'not an address'])(
      'refuses the issuer %s at its own field',
      async (issuer) => {
        await fillSetUp()
        await setInputValue('sso-issuer-url', issuer)
        await saveConnection()

        expect(text('sso-issuer-url-error')).toContain('full address')
        expect(document.activeElement).toBe(getInput('sso-issuer-url'))
        expect(mockPOST).not.toHaveBeenCalled()
      },
    )

    it('puts a refusal at its field and keeps what was typed', async () => {
      mockPOST.mockResolvedValue(
        problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.issuer_url', message: 'issuer_url must use https' }],
        }),
      )
      await fillSetUp()
      await saveConnection()

      expect(text('sso-issuer-url-error')).toBe('issuer_url must use https')
      expect(document.activeElement).toBe(getInput('sso-issuer-url'))
      expect(getInput('sso-client-secret').value).toBe(SECRET)
    })

    it('shows other refusals above the button, as text', async () => {
      mockPOST.mockResolvedValue(problem(403, undefined, 'exists <img src=x onerror=alert(1)>'))
      await fillSetUp()
      await saveConnection()

      expect(text('sso-form-error')).toBe('exists <img src=x onerror=alert(1)>')
      expect(findTestId('sso-form-error')!.getAttribute('role')).toBe('alert')
      expect(document.querySelector('img')).toBeNull()
    })

    it('reports a request that failed to be sent', async () => {
      mockPOST.mockRejectedValue(new Error('boom'))
      await fillSetUp()
      await saveConnection()

      expect(text('sso-form-error')).toBe('Could not save the connection. Please try again.')
    })

    it('sends once while a save runs, and gives focus back after a refusal', async () => {
      const answer = hold(mockPOST)
      await fillSetUp()
      const button = getInput('sso-form-save')
      button.focus()
      await saveConnection()
      await saveConnection()
      expect(button.disabled).toBe(true)
      expect(mockPOST).toHaveBeenCalledTimes(1)

      loseFocus()
      await answer(problem(503, undefined, 'Could not reach the server.'))
      expect(document.activeElement).toBe(button)
    })
  })

  describe('edits', () => {
    const saved = (overrides = {}) => mockPATCH.mockResolvedValue(ok(makeSSO(overrides)))

    it('shows the stored values and never the masked secret', async () => {
      await mountWith(makeSSO())

      expect(getInput('sso-issuer-url').value).toBe('https://idp.example.com')
      expect(getInput('sso-client-id').value).toBe('cvert-ops')
      expect(getInput('sso-client-secret').value).toBe('')
      expect(getInput('sso-client-secret').type).toBe('password')
      expect(wrapper.text()).toContain('Leave empty to keep the stored secret')
      for (const input of document.querySelectorAll('input')) expect(input.value).not.toContain('***')
    })

    it('keeps the client secret from password managers', async () => {
      await mountWith(makeSSO())
      const secret = getInput('sso-client-secret')

      // Browsers fill a saved password in despite "off", but not into this.
      expect(secret.autocomplete).toBe('new-password')
      expect(secret.getAttributeNames()).toEqual(
        expect.arrayContaining(['data-1p-ignore', 'data-bwignore', 'data-lpignore', 'data-form-type']),
      )
    })

    it('sends only what changed, without an empty secret', async () => {
      await mountWith(makeSSO())
      saved({ display_name: 'Acme Login' })
      await setInputValue('sso-display-name', 'Acme Login')
      await saveConnection()

      expect(mockPATCH).toHaveBeenCalledExactlyOnceWith(PATH, {
        params: { path: { org_id: 'org-1' } },
        body: { display_name: 'Acme Login' },
      })
      expect(text('sso-form-outcome')).toBe('Saved.')
    })

    it('does not refuse a stored value over the limit when another one changes', async () => {
      const client_id = 'a'.repeat(300)
      await mountWith(makeSSO({ client_id, enabled: false }))
      mockPATCH.mockResolvedValueOnce(ok(makeSSO({ client_id, enabled: false, display_name: 'Other' })))
      await setInputValue('sso-display-name', 'Other')
      await saveConnection()

      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { display_name: 'Other' } })
      expect(findTestId('sso-client-id-error')).toBeNull()
    })

    it('sends nothing when nothing changed', async () => {
      await mountWith(makeSSO())
      await saveConnection()

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(text('sso-form-outcome')).toBe('No changes to save.')
    })

    it('sends changed scopes once each', async () => {
      await mountWith(makeSSO())
      saved({ scopes: ['openid', 'email'] })
      await setInputValue('sso-scopes', ' openid  email openid ')
      await saveConnection()
      await confirm()

      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { scopes: ['openid', 'email'] } })
      expect(getInput('sso-scopes').value).toBe('openid email')
    })

    it('lets a connection stored without openid be disabled, but not saved enabled', async () => {
      await mountWith(makeSSO({ scopes: ['email'] }))
      await setInputValue('sso-display-name', 'Acme Login')
      await saveConnection()
      expect(text('sso-scopes-error')).toContain('openid')

      saved({ scopes: ['email'], enabled: false })
      await setInputValue('sso-display-name', 'Acme SSO')
      await setChecked('sso-enabled', false)
      await saveConnection()
      await confirm()
      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { enabled: false } })
    })

    it('sends a typed secret and forgets it once saved', async () => {
      await mountWith(makeSSO({ enabled: false }))
      saved({ enabled: false })
      await setInputValue('sso-client-secret', SECRET)
      await saveConnection()

      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { client_secret: SECRET } })
      expect(getInput('sso-client-secret').value).toBe('')
      expect(document.body.innerHTML).not.toContain(SECRET)
      expect(JSON.stringify({ ...localStorage })).not.toContain(SECRET)
    })

    it('refuses a secret of blanks', async () => {
      await mountWith(makeSSO())
      await setInputValue('sso-client-secret', '   ')
      await saveConnection()

      expect(text('sso-client-secret-error')).toBe('The client secret cannot be blank.')
      expect(mockPATCH).not.toHaveBeenCalled()
    })

    it.each([
      ['http://idp.example.com'],
      ['https://other.example.com'],
      ['https://idp.example.com:8443'],
    ])('asks for the secret again when the issuer becomes %s', async (issuer) => {
      await mountWith(makeSSO({ enabled: false }))
      await setInputValue('sso-issuer-url', issuer)
      await saveConnection()

      expect(text('sso-client-secret-error')).toContain('Enter the client secret again')
      expect(document.activeElement).toBe(getInput('sso-client-secret'))
      expect(mockPATCH).not.toHaveBeenCalled()

      saved({ enabled: false, issuer_url: issuer })
      await setInputValue('sso-client-secret', SECRET)
      await saveConnection()
      await confirm()
      expect(mockPATCH.mock.lastCall![1]).toMatchObject({
        body: { issuer_url: issuer, client_secret: SECRET },
      })
    })

    it('keeps the stored secret for another path of the same issuer host', async () => {
      await mountWith(makeSSO({ enabled: false }))
      saved({ enabled: false, issuer_url: 'https://idp.example.com/tenant' })
      await setInputValue('sso-issuer-url', 'https://idp.example.com/tenant')
      await saveConnection()
      await confirm()

      expect(mockPATCH.mock.lastCall![1]).toEqual({
        params: { path: { org_id: 'org-1' } },
        body: { issuer_url: 'https://idp.example.com/tenant' },
      })
    })

    it('shows the server asking for the secret at the field', async () => {
      await mountWith(makeSSO({ enabled: false }))
      const message = 'client_secret is required when the issuer moves to another host'
      mockPATCH.mockResolvedValue(
        problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.client_secret', message }],
        }),
      )
      await setInputValue('sso-issuer-url', 'https://idp.example.com/tenant')
      await saveConnection()
      await confirm()

      expect(text('sso-client-secret-error')).toBe(message)
    })

    it('does not ask for the secret again for an issuer that is not an address', async () => {
      await mountWith(makeSSO())
      await setInputValue('sso-issuer-url', 'idp.example.com')
      await saveConnection()

      expect(text('sso-issuer-url-error')).toContain('full address')
      expect(findTestId('sso-client-secret-error')).toBeNull()
      expect(wrapper.text()).toContain('Leave empty to keep the stored secret')
      expect(findTestId('confirm-action')).toBeNull()
    })

    it('shows a role lost in another session in the form', async () => {
      await mountWith(makeSSO())
      mockPATCH.mockResolvedValue(problem(403, undefined, 'insufficient role'))
      await setInputValue('sso-display-name', 'Acme Login')
      await saveConnection()

      expect(text('sso-form-error')).toBe('insufficient role')
      expect(getInput('sso-display-name').value).toBe('Acme Login')
    })
  })

  describe('edits that can lock members out', () => {
    it('warns before disabling', async () => {
      await mountWith(makeSSO())
      mockPATCH.mockResolvedValue(ok(makeSSO({ enabled: false })))
      await setChecked('sso-enabled', false)
      await saveConnection()

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(bodyText()).toContain('Disable single sign-on?')
      expect(bodyText()).toContain('cannot sign in')
      await confirm()

      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { enabled: false } })
      expect(findTestId('confirm-action')).toBeNull()
      expect(text('sso-form-outcome')).toBe('Saved.')
      expect(getInput('sso-enabled').checked).toBe(false)
    })

    it.each([
      ['sso-issuer-url', 'https://idp.example.com/tenant', 'removes every member\'s link to the identity provider'],
      ['sso-client-id', 'other-client', 'Members may also have to link their account again'],
    ])('says how a changed %s affects the links of members', async (id, value, linking) => {
      await mountWith(makeSSO())
      await setInputValue(id, value)
      await saveConnection()

      expect(bodyText()).toContain(linking)
    })

    it.each([
      ['sso-issuer-url', 'https://idp.example.com/tenant', 'is locked out'],
      ['sso-client-id', 'other-client', 'can be locked out'],
    ])('says who a changed %s locks out', async (id, value, lockedOut) => {
      await mountWith(makeSSO())
      await setInputValue(id, value)
      await saveConnection()

      expect(bodyText()).toContain(`without another way to sign in, such as a password, ${lockedOut}`)
    })

    it.each([
      ['sso-issuer-url', 'https://idp.example.com/tenant', true],
      ['sso-client-id', 'other-client', true],
      ['sso-client-secret', SECRET, false],
      ['sso-scopes', 'openid groups', false],
    ])('warns before a changed %s of an enabled connection', async (id, value, affectsLinks) => {
      await mountWith(makeSSO())
      await setInputValue(id, value)
      await saveConnection()

      expect(bodyText()).toContain('Change how members sign in?')
      expect(bodyText()).toContain('If a value is wrong, members cannot sign in')
      expect(bodyText()).toContain('without another way to sign in')
      expect(/their account again|link it again/.test(bodyText())).toBe(affectsLinks)
      expect(document.body.innerHTML).not.toContain(SECRET)
      await clickTestId('confirm-cancel')
      await flushPromises()
      expect(mockPATCH).not.toHaveBeenCalled()
      expect(getInput(id).value).toBe(value)
    })

    it('warns before a changed issuer of a disabled connection, whose members can have links', async () => {
      await mountWith(makeSSO({ enabled: false }))
      await setInputValue('sso-issuer-url', 'https://idp.example.com/tenant')
      await saveConnection()

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(bodyText()).toContain('removes every member\'s link to the identity provider')
      expect(bodyText()).not.toContain('If a value is wrong')
    })

    it('warns of both when it is disabled and gets another issuer', async () => {
      await mountWith(makeSSO())
      await setInputValue('sso-issuer-url', 'https://idp.example.com/tenant')
      await setChecked('sso-enabled', false)
      await saveConnection()

      expect(bodyText()).toContain('Disable single sign-on?')
      expect(bodyText()).toContain('while it is disabled')
      expect(bodyText()).toContain('removes every member\'s link to the identity provider')
    })

    it('does not warn before other changes while the connection is disabled', async () => {
      await mountWith(makeSSO({ enabled: false }))
      mockPATCH.mockResolvedValue(ok(makeSSO({ enabled: false, client_id: 'other-client' })))
      await setInputValue('sso-client-id', 'other-client')
      await saveConnection()

      expect(findTestId('confirm-action')).toBeNull()
      expect(mockPATCH).toHaveBeenCalledTimes(1)
    })

    it('shows a refusal in the dialog and at the field', async () => {
      await mountWith(makeSSO())
      mockPATCH.mockResolvedValue(
        problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.issuer_url', message: 'issuer_url must not contain a fragment' }],
        }),
      )
      await setInputValue('sso-issuer-url', 'https://idp.example.com/#x')
      await saveConnection()
      await confirm()

      expect(text('confirm-error')).toBe('issuer_url must not contain a fragment')
      expect(text('sso-issuer-url-error')).toBe('issuer_url must not contain a fragment')
    })
  })

  // Another owner, or a request whose answer was lost, changed what is stored.
  describe('settings that are not as the page shows them', () => {
    const OUTDATED = 'This page was out of date. It shows the saved settings now.'

    it('shows the stored connection when one was already set up', async () => {
      mockGET.mockResolvedValue(notConfigured())
      await mountPage()
      await fillSetUp()
      mockGET.mockResolvedValue(ok(makeSSO({ display_name: 'Set up elsewhere' })))
      mockPOST.mockResolvedValue(problem(409, undefined, 'SSO connection already exists for this org'))
      await saveConnection()

      expect(getInput('sso-display-name').value).toBe('Set up elsewhere')
      expect(getInput('sso-client-secret').value).toBe('')
      expect(text('page-notice')).toBe(OUTDATED)
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it.each(['connection', 'warned connection', 'domains'])(
      'shows the set-up form when the connection of changed %s is gone',
      async (what) => {
        await mountWith(makeSSO())
        mockGET.mockResolvedValue(notConfigured())
        mockPATCH.mockResolvedValue(notConfigured())
        mockPUT.mockResolvedValue(notConfigured())
        if (what === 'domains') {
          await wrapper.get('[data-testid="sso-domains"]').setValue('example.com\nexample.org')
          await saveDomains()
        } else {
          await setInputValue(what === 'connection' ? 'sso-display-name' : 'sso-client-id', 'Changed')
          await saveConnection()
          if (what === 'warned connection') await confirm()
        }

        expect(wrapper.text()).toContain('Single sign-on is not set up')
        expect(getInput('sso-display-name').value).toBe('')
        expect(findTestId('confirm-action')).toBeNull()
        expect(text('page-notice')).toBe(OUTDATED)
      },
    )
  })

  describe('email domains', () => {
    const field = () => findTestId('sso-domains') as HTMLTextAreaElement

    async function typeDomains(value: string) {
      await wrapper.get('[data-testid="sso-domains"]').setValue(value)
    }

    it('sends the whole list, trimmed, in lower case and without repeats', async () => {
      await mountWith(makeSSO())
      mockPUT.mockResolvedValue(ok({ domains: listed('example.com', 'example.org') }))
      await typeDomains(' Example.com \n\nexample.org\nEXAMPLE.org\n')
      await saveDomains()

      expect(mockPUT).toHaveBeenCalledExactlyOnceWith('/orgs/{org_id}/sso/domains', {
        params: { path: { org_id: 'org-1' } },
        body: { domains: ['example.com', 'example.org'] },
      })
      expect(field().value).toBe('example.com\nexample.org')
      expect(text('sso-domains-outcome')).toBe('Saved.')
    })

    it('sends once while a save runs', async () => {
      await mountWith(makeSSO())
      await wrapper.get('[data-testid="sso-domains"]').setValue('example.com\nexample.org')
      hold(mockPUT)
      await saveDomains()
      await saveDomains()

      expect(mockPUT).toHaveBeenCalledTimes(1)
    })

    it('says what they are for', async () => {
      await mountWith(makeSSO())

      expect(wrapper.text()).toContain(
        'The API finds this connection from an email address in one of these domains, once you have verified that the domain is yours. The login page does not use them.',
      )
    })

    it('leaves unsaved edits of the connection alone', async () => {
      await mountWith(makeSSO())
      mockPUT.mockResolvedValue(ok({ domains: listed('example.com', 'example.org') }))
      await setInputValue('sso-display-name', 'Half typed')
      await typeDomains('example.com\nexample.org')
      await saveDomains()

      expect(getInput('sso-display-name').value).toBe('Half typed')
    })

    it('names the domains it removes and asks first', async () => {
      await mountWith(makeSSO({ domains: listed('example.com', 'example.net', 'example.org') }))
      mockPUT.mockResolvedValue(ok({ domains: listed('example.com') }))
      await typeDomains('example.com')
      await saveDomains()

      expect(mockPUT).not.toHaveBeenCalled()
      const dialog = document.querySelector('[role="alertdialog"]')!.textContent
      expect(dialog).toContain('example.net, example.org')
      expect(dialog).not.toContain('example.com')
      await confirm()
      expect(mockPUT.mock.lastCall![1]).toMatchObject({ body: { domains: ['example.com'] } })
    })

    it('sends nothing for the same domains', async () => {
      await mountWith(makeSSO())
      await typeDomains('EXAMPLE.com')
      await saveDomains()

      expect(mockPUT).not.toHaveBeenCalled()
      expect(text('sso-domains-outcome')).toBe('No changes to save.')
    })

    it.each([
      [
        problem(422, undefined, 'validation failed', {
          errors: [{ location: 'body.domains', message: 'invalid domain: nodot has no dot' }],
        }),
        'invalid domain: nodot has no dot',
      ],
    ])('shows a refusal at the field', async (answer, message) => {
      await mountWith(makeSSO())
      mockPUT.mockResolvedValue(answer)
      await typeDomains('example.com\nnodot')
      await saveDomains()

      expect(text('sso-domains-error')).toBe(message)
      expect(field().getAttribute('aria-invalid')).toBe('true')
      expect(document.activeElement).toBe(field())
      expect(field().value).toBe('example.com\nnodot')
    })

    describe('proof of ownership', () => {
      const VERIFY = '/orgs/{org_id}/sso/domains/{domain}/verify'
      const pending = makeSSODomain({
        domain: 'example.org',
        status: 'pending',
        record_name: '_cvert-ops-challenge.example.org',
        record_value: 'a1b2c3',
      })
      const verified = makeSSODomain({ domain: 'example.org' })
      const verify = async () => {
        await clickTestId('sso-domain-example.org-verify')
        await flushPromises()
      }

      it('shows the record of a domain that is not verified, and none for a verified one', async () => {
        await mountWith(makeSSO({ domains: [makeSSODomain(), pending] }))

        expect(text('sso-domain-example.com')).toMatch(/^example\.com\s*Verified$/)
        expect(text('sso-domain-example.org')).toContain('Not verified')
        expect(getInput('sso-domain-example.org-name').value).toBe('_cvert-ops-challenge.example.org')
        expect(getInput('sso-domain-example.org-value').value).toBe('a1b2c3')
      })

      it('verifies a domain and leaves the others and typed text alone', async () => {
        await mountWith(makeSSO({ domains: [makeSSODomain(), pending] }))
        await typeDomains('example.com\nexample.org\nhalf-typed')
        mockPOST.mockResolvedValue(ok(verified))
        await verify()

        expect(mockPOST).toHaveBeenCalledExactlyOnceWith(VERIFY, {
          params: { path: { org_id: 'org-1', domain: 'example.org' } },
        })
        expect(text('sso-domain-example.org')).toMatch(/^example\.org\s*Verified$/)
        expect(text('sso-domain-example.com')).toMatch(/^example\.com\s*Verified$/)
        expect(document.activeElement).toBe(findTestId('sso-domain-example.org'))
        expect(field().value).toBe('example.com\nexample.org\nhalf-typed')
      })

      it('says why a domain could not be verified, and can try again', async () => {
        await mountWith(makeSSO({ domains: [pending] }))
        mockPOST.mockResolvedValueOnce(problem(422, undefined, 'no TXT record found'))
        await verify()
        expect(text('sso-domain-example.org-error')).toBe('no TXT record found')

        mockPOST.mockRejectedValueOnce(new TypeError('Failed to fetch'))
        await verify()
        expect(text('sso-domain-example.org-error')).toBe('Could not verify the domain. Please try again.')

        mockPOST.mockResolvedValueOnce(ok(verified))
        await verify()
        expect(findTestId('sso-domain-example.org-error')).toBeNull()
      })

      it('sends once while the lookup runs', async () => {
        await mountWith(makeSSO({ domains: [pending] }))
        const answer = hold(mockPOST)
        await verify()
        expect(text('sso-domain-example.org-verify')).toBe('Verifying...')
        await verify()
        expect(mockPOST).toHaveBeenCalledTimes(1)
        await answer(ok(verified))
        expect(text('sso-domain-example.org')).toContain('Verified')
      })

      it('drops a domain that is gone and keeps typed text', async () => {
        await mountWith(makeSSO({ domains: [pending] }))
        await setInputValue('sso-display-name', 'Half typed')
        await typeDomains('example.org\nhalf-typed')
        mockGET.mockResolvedValue(ok(makeSSO({ domains: [] })))
        mockPOST.mockResolvedValue(problem(404, undefined, 'the SSO connection does not have this domain'))
        await verify()

        expect(text('page-notice')).toBe('That domain is no longer saved for this organization.')
        expect(findTestId('sso-domain-list')).toBeNull()
        expect(getInput('sso-display-name').value).toBe('Half typed')
        expect(field().value).toBe('example.org\nhalf-typed')
      })

      it('shows the set-up form when the connection is gone', async () => {
        await mountWith(makeSSO({ domains: [pending] }))
        mockGET.mockResolvedValue(notConfigured())
        mockPOST.mockResolvedValue(notConfigured())
        await verify()

        expect(wrapper.text()).toContain('Single sign-on is not set up')
      })

      it('leaves focus where the user has moved it during the lookup', async () => {
        await mountWith(makeSSO({ domains: [pending] }))
        const answer = hold(mockPOST)
        await verify()
        field().focus()
        await answer(ok(verified))

        expect(text('sso-domain-example.org')).toMatch(/^example\.org\s*Verified$/)
        expect(document.activeElement).toBe(field())
      })

      it('says when the server does not check ownership', async () => {
        await mountWith(makeSSO({ domains: [makeSSODomain({ status: 'unchecked' })] }))

        expect(text('sso-domain-example.com')).toContain('This server does not check who owns email domains.')
        expect(findTestId('sso-domain-example.com-verify')).toBeNull()
      })
    })
  })

  describe('member links', () => {
    it('gives the link and the sign-in address of an enabled connection', async () => {
      await mountWith(makeSSO())
      const origin = window.location.origin

      expect(getInput('sso-link-address').value).toBe(`${origin}/orgs/org-1/sso/link`)
      expect(getInput('sso-sign-in-address').value).toBe(`${origin}/api/v1/auth/oidc/sso-001/login`)
      expect(findTestId('sso-link-account')?.getAttribute('href')).toBe('/orgs/org-1/sso/link')
    })

    it('gives none while the saved connection is disabled', async () => {
      await mountWith(makeSSO({ enabled: false }))
      await setChecked('sso-enabled', true)

      expect(findTestId('sso-link-account')).toBeNull()
      expect(findTestId('sso-link-address')).toBeNull()
      expect(findTestId('sso-sign-in-address')).toBeNull()
      expect(wrapper.text()).toContain('Enable the connection and save it')
    })
  })

  describe('deletion', () => {
    async function openDelete() {
      await clickTestId('sso-delete')
      await flushPromises()
    }

    it('needs the display name, then goes back to the set-up form', async () => {
      await mountWith(makeSSO())
      await openDelete()
      expect(bodyText()).toContain('cannot sign in')
      expect(getInput('confirm-action').disabled).toBe(true)
      await setInputValue('confirm-phrase', 'Acme SSO')
      mockDELETE.mockResolvedValue(ok(undefined))
      mockGET.mockResolvedValue(notConfigured())
      await confirm()

      expect(mockDELETE).toHaveBeenCalledExactlyOnceWith(PATH, {
        params: { path: { org_id: 'org-1' } },
      })
      expect(wrapper.text()).toContain('Single sign-on is not set up')
      expect(getInput('sso-display-name').value).toBe('')
      expect(text('page-notice')).toBe('The connection was deleted.')
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it('says nothing of it on the page of an organization switched to meanwhile', async () => {
      await mountWith(makeSSO())
      await openDelete()
      await setInputValue('confirm-phrase', 'Acme SSO')
      mockDELETE.mockResolvedValue(ok(undefined))
      const answer = hold(mockGET)
      await confirm()
      mockGET.mockResolvedValue(ok(makeSSO({ id: 'sso-2', org_id: 'org-2', display_name: 'Globex' })))
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await answer(notConfigured())

      expect(getInput('sso-display-name').value).toBe('Globex')
      expect(text('page-notice')).toBe('')
    })

    it('links to the SCIM page when SCIM uses the connection', async () => {
      await mountWith(makeSSO())
      await openDelete()
      await setInputValue('confirm-phrase', 'Acme SSO')
      mockDELETE.mockResolvedValue(
        problem(409, undefined, 'SSO connection has active SCIM provisioning.'),
      )
      await confirm()

      const error = findTestId('confirm-error')!
      expect(error.textContent).toContain('SSO connection has active SCIM provisioning.')
      expect(error.querySelector('a')!.getAttribute('href')).toBe('/settings/scim')
      expect(findTestId('sso-form')).not.toBeNull()
    })

    it('shows another failure without that link', async () => {
      await mountWith(makeSSO())
      await openDelete()
      await setInputValue('confirm-phrase', 'Acme SSO')
      mockDELETE.mockResolvedValue(problem(503, undefined, 'Could not reach the server.'))
      await confirm()

      expect(text('confirm-error')).toBe('Could not reach the server.')
      expect(findTestId('confirm-error')!.querySelector('a')).toBeNull()
    })

    it('takes a connection already deleted elsewhere as deleted', async () => {
      await mountWith(makeSSO())
      await openDelete()
      await setInputValue('confirm-phrase', 'Acme SSO')
      mockDELETE.mockResolvedValue(notConfigured())
      mockGET.mockResolvedValue(notConfigured())
      await confirm()

      expect(wrapper.text()).toContain('Single sign-on is not set up')
    })
  })
})
