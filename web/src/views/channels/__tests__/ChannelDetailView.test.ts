// ABOUTME: Tests for the page of one notification channel.
// ABOUTME: Covers the page states, roles, editing, the signing secret, the test, deleting and its deliveries.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  loseFocus,
  setInputValue,
} from '@/__tests__/dom'
import { makeChannel, makeDelivery, makeEmailChannel, ok, problem } from '@/__tests__/fixtures'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import { mountAt, signIn } from '@/__tests__/page'
// Imported here so that loading them does not count against the first test's time.
import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

const CHANNEL = '/orgs/{org_id}/channels/{id}'
const DELIVERIES = '/orgs/{org_id}/deliveries'
const SECRET = '5ec7e7aa11bb22cc'
const WRITE_CONTROLS = ['edit-channel', 'rotate-secret', 'clear-secret', 'test-channel', 'delete-channel']

const webhook = makeChannel({ id: 'ch-1', name: 'Ops' })
const ofChannel = { params: { path: { org_id: 'org-1', id: 'ch-1' } } }

let wrapper: VueWrapper
let router: Router
let channel: () => unknown
let deliveries: () => unknown

const writeControls = () => WRITE_CONTROLS.filter((id) => findTestId(id) !== null)

async function open(role = 'admin', url = '/settings/channels/ch-1') {
  const auth = signIn(role)
  ;({ wrapper, router } = await mountAt(url))
  return auth
}

const callsTo = (path: string) => mockGET.mock.calls.filter(([called]) => called === path)

async function click(id: string) {
  await clickTestId(id)
  await flushPromises()
}

// Leaves the request open until the test answers it.
function hold(method: typeof mockPOST) {
  let resolve!: (result: unknown) => void
  method.mockReturnValue(new Promise((r) => (resolve = r)))
  return async (result: unknown) => {
    resolve(result)
    await flushPromises()
  }
}

describe('ChannelDetailView', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    channel = () => ok(webhook)
    deliveries = () => ok({ items: [] })
    mockGET.mockImplementation(async (path) =>
      path === CHANNEL ? channel() : path === DELIVERIES ? deliveries() : ok({ items: [] }),
    )
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe('page states', () => {
    it('says that it is loading, under a heading', async () => {
      channel = () => new Promise(() => {})
      await open()

      expect(wrapper.get('h1').text()).toBe('Notification Channel')
      expect(wrapper.text()).toContain('Loading channel...')
    })

    it('shows the settings of a webhook channel without its secrets', async () => {
      await open('viewer')

      expect(callsTo(CHANNEL)).toEqual([[CHANNEL, { ...ofChannel, signal: expect.any(AbortSignal) }]])
      expect(wrapper.get('h1').text()).toBe('Ops')
      const settings = findTestId('channel-settings')!.textContent
      expect(settings).toContain('Webhook')
      expect(settings).toContain('https://hooks.example.com/***')
      expect(settings).toContain('JSON')
      expect(settings).toContain('X-Api-Key')
      expect(wrapper.html()).not.toContain('[REDACTED]')
    })

    it.each(['member', 'viewer'])('shows a %s no control that changes anything', async (role) => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      await open(role)

      expect(writeControls()).toEqual([])
      expect(wrapper.text()).toContain('X-CVErtOps-Signature')
    })

    it.each(['admin', 'owner'])('shows them to an %s', async (role) => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      await open(role)

      expect(writeControls()).toEqual(WRITE_CONTROLS)
    })

    it.each([
      ['not found', problem(404, undefined, 'not found'), 'Not found', true],
      ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'Organization suspended', false],
      ['forbidden', problem(403, undefined, 'not a member'), 'You do not have access to this page', true],
    ])('explains a channel that is %s, without controls', async (_state, answer, title, linksBack) => {
      channel = () => answer
      await open()

      expect(wrapper.text()).toContain(title)
      expect(wrapper.findAll('[aria-live] a').map((a) => a.attributes('href'))).toEqual(
        linksBack ? ['/settings/channels'] : [],
      )
      expect(writeControls()).toEqual([])
      expect(callsTo(DELIVERIES)).toHaveLength(0)
    })

    it('shows a failure and loads again on request', async () => {
      channel = () => problem(500, undefined, 'internal error')
      await open()
      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load the channel. Please try again.')

      channel = () => ok(webhook)
      await click('retry')
      expect(wrapper.get('h1').text()).toBe('Ops')
    })

    it('goes to the list when the org changes', async () => {
      const auth = await open()
      auth.setActiveOrg('org-2')
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/settings/channels'))

      const paths = [...callsTo(CHANNEL), ...callsTo(DELIVERIES)].map(
        ([, options]) => (options as typeof ofChannel).params.path.org_id,
      )
      expect(paths).not.toContain('org-2')
    })

    it('loads the other channel when the address changes, and drops what was open for this one', async () => {
      const answer = hold(mockPOST)
      await open()
      await click('edit-channel')
      await click('test-channel')

      channel = () => ok(makeChannel({ id: 'ch-2', name: 'Chat' }))
      await router.push('/settings/channels/ch-2')
      await flushPromises()
      await answer(ok({ success: true }))

      expect(wrapper.get('h1').text()).toBe('Chat')
      expect(callsTo(CHANNEL).at(-1)![1]).toMatchObject({ params: { path: { id: 'ch-2' } } })
      expect(findTestId('channel-name')).toBeNull()
      expect(findTestId('test-result')!.textContent).toBe('')
    })

    it('sends no request for the page when it is left', async () => {
      await open()
      await router.push('/settings/deliveries')
      await flushPromises()

      expect(callsTo(CHANNEL)).toHaveLength(1)
    })
  })

  describe('editing', () => {
    it('shows the saved settings and gives focus back to Edit', async () => {
      const answer = hold(mockPATCH)
      await open()
      await click('edit-channel')
      expect(document.activeElement).toBe(getInput('channel-name'))
      await setInputValue('channel-name', 'Ops 2')
      document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
      await flushPromises()
      await answer(ok({ ...webhook, name: 'Ops 2' }))

      expect(mockPATCH.mock.calls).toEqual([[CHANNEL, { ...ofChannel, body: { name: 'Ops 2' } }]])
      expect(wrapper.get('h1').text()).toBe('Ops 2')
      expect(findTestId('channel-name')).toBeNull()
      expect(document.activeElement).toBe(findTestId('edit-channel'))
      expect(findTestId('settings-status')!.textContent).toBe('Settings saved.')
    })

    it('forgets a typed address on Cancel', async () => {
      await open()
      await click('edit-channel')
      await click('change-url')
      await setInputValue('webhook-url', 'https://hooks.example.com/secret-path')
      await click('cancel-channel')
      await click('confirm-action')

      expect(document.activeElement).toBe(findTestId('edit-channel'))
      await click('edit-channel')
      expect(findTestId('stored-url')!.textContent).toBe('https://hooks.example.com/***')
      expect(mockPATCH).not.toHaveBeenCalled()
    })
  })

  it('tells viewers of a Teams channel what Delivered means, and only those', async () => {
    channel = () => ok({ ...webhook, config: { url: 'https://a.logic.azure.com/***', format: 'teams' } })
    await open('viewer')
    const text = findTestId('teams-notes')!.textContent
    expect(text).toContain('accepted')
    expect(text).toContain('run history')
    expect(text).toContain('co-owner')
    expect(text).toContain('10 CVEs')

    channel = () => ok(makeChannel({ id: 'ch-2' }))
    await router.push('/settings/channels/ch-2')
    await flushPromises()
    expect(findTestId('teams-notes')).toBeNull()
  })

  describe('signing', () => {
    it('documents how a receiver checks a delivery', async () => {
      await open('viewer')
      const text = findTestId('channel-signing')!.textContent!.replace(/\s+/g, ' ')

      expect(text).toContain('X-CVErt-Timestamp')
      expect(text).toContain('X-CVErtOps-Signature')
      expect(text).toContain('X-CVErtOps-Signature-Secondary')
      expect(text).toContain('sha256=<hex>')
      expect(text).toContain('HMAC-SHA-256')
      expect(text).toContain('timestamp + "." + body')
      expect(text).toContain('5 minutes')
    })

    it.each([
      ['Microsoft Teams', { url: 'https://a.logic.azure.com/***', format: 'teams' }],
      ['Slack', { url: 'https://hooks.slack.com/***', format: 'slack' }],
    ])('says that %s checks no signature, in place of how to check one', async (receiver, config) => {
      channel = () => ok({ ...webhook, config })
      await open()
      const text = findTestId('channel-signing')!.textContent

      expect(text).toContain(`${receiver} does not check signatures`)
      expect(text).not.toContain('HMAC')
      // A secret that cannot be read stops the channel until it is rotated.
      expect(findTestId('rotate-secret')).not.toBeNull()
    })

    it('is not shown for an email channel', async () => {
      channel = () => ok(makeEmailChannel({ id: 'ch-1' }))
      await open()

      expect(findTestId('channel-signing')).toBeNull()
      expect(findTestId('test-channel')).not.toBeNull()
      expect(findTestId('channel-settings')!.textContent).toContain('security@example.com')
    })

    it('rotates once, shows the secret once, and then offers to clear the previous one', async () => {
      const answer = hold(mockPOST)
      await open()
      expect(findTestId('clear-secret')).toBeNull()
      await click('rotate-secret')
      expect(bodyText()).toContain('keeps signing')
      expect(bodyText()).not.toContain('stops now')
      await click('confirm-action')
      await click('confirm-action')
      expect(mockPOST.mock.calls).toEqual([[`${CHANNEL}/rotate-secret`, ofChannel]])

      channel = () => ok({ ...webhook, has_secondary_secret: true })
      await answer(ok({ signing_secret: SECRET }))
      expect(getInput('one-time-secret').value).toBe(SECRET)
      expect(findTestId('clear-secret')).not.toBeNull()

      await click('secret-saved')
      await click('secret-done')
      const inputs = [...document.querySelectorAll('input')].map((input) => input.value)
      expect(document.documentElement.outerHTML + inputs.join() + JSON.stringify({ ...localStorage })).not.toContain(SECRET)
      expect(router.currentRoute.value.fullPath).toBe('/settings/channels/ch-1')
    })

    it('keeps the secret on screen when the channel can no longer be loaded', async () => {
      mockPOST.mockResolvedValue(ok({ signing_secret: SECRET }))
      await open()
      await click('rotate-secret')
      channel = () => problem(404, undefined, 'not found')
      await click('confirm-action')

      expect(getInput('one-time-secret').value).toBe(SECRET)
    })

    it('warns that an earlier previous secret stops with the rotation', async () => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      await open()
      await click('rotate-secret')

      expect(bodyText()).toContain('stops now')
    })

    // The answer can be lost after the server has rotated the secret. A second rotation
    // would then stop the one the receiver has.
    it.each([
      ['is lost', () => Promise.resolve(problem(503, undefined, 'Could not reach the server. Try again.'))],
      ['breaks off', () => Promise.reject(new SyntaxError('Unexpected end of JSON input'))],
    ])('looks at the channel again when the answer to a rotation %s, and says what may have happened', async (_case, answer) => {
      mockPOST.mockImplementation(answer)
      await open()
      await click('rotate-secret')
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      await click('confirm-action')

      expect(findTestId('confirm-error')!.textContent).toContain('may have been rotated all the same')
      expect(findTestId('confirm-error')!.textContent).not.toMatch(/try again/i)
      expect(findTestId('one-time-secret')).toBeNull()
      expect(bodyText()).toContain('stops now')
    })

    it('shows the reason when the server refuses a rotation', async () => {
      mockPOST.mockResolvedValue(problem(403, undefined, 'insufficient permissions'))
      await open()
      await click('rotate-secret')
      await click('confirm-action')

      expect(findTestId('confirm-error')!.textContent).toBe('insufficient permissions')
    })

    it.each([
      ['another org is opened', (auth: ReturnType<typeof signIn>) => auth.setActiveOrg('org-2')],
      ['the user is signed out', (auth: ReturnType<typeof signIn>) => auth.clearAuth()],
    ])('drops the secret as soon as %s, before the page is left', async (_case, leave) => {
      mockPOST.mockResolvedValue(ok({ signing_secret: SECRET }))
      const auth = await open()
      vi.spyOn(router, 'push').mockResolvedValue(undefined)
      await click('rotate-secret')
      await click('confirm-action')
      expect(getInput('one-time-secret').value).toBe(SECRET)

      leave(auth)
      await vi.waitFor(() => expect(findTestId('one-time-secret')).toBeNull())
    })

    it('shows no secret that arrives after another org was opened', async () => {
      const answer = hold(mockPOST)
      const auth = await open()
      vi.spyOn(router, 'push').mockResolvedValue(undefined)
      await click('rotate-secret')
      await click('confirm-action')
      auth.setActiveOrg('org-2')
      await flushPromises()
      await answer(ok({ signing_secret: SECRET }))

      expect(findTestId('one-time-secret')).toBeNull()
    })

    it('clears the previous secret and moves focus to Rotate', async () => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      mockPOST.mockResolvedValue(ok(undefined))
      await open()
      await click('clear-secret')
      expect(bodyText()).toContain('will reject deliveries')
      channel = () => ok(webhook)
      loseFocus()
      await click('confirm-action')

      expect(mockPOST.mock.calls).toEqual([[`${CHANNEL}/clear-secondary`, ofChannel]])
      expect(findTestId('clear-secret')).toBeNull()
      await vi.waitFor(() => expect(document.activeElement).toBe(findTestId('rotate-secret')))
    })

    it('takes the previous secret as cleared when only the answer was lost', async () => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      mockPOST.mockResolvedValue(problem(503, undefined, 'Could not reach the server.'))
      await open()
      await click('clear-secret')
      channel = () => ok(webhook)
      await click('confirm-action')

      await vi.waitFor(() => expect(findTestId('confirm-action')).toBeNull())
      expect(findTestId('clear-secret')).toBeNull()
      await vi.waitFor(() => expect(document.activeElement).toBe(findTestId('rotate-secret')))
    })

    it('shows why clearing failed', async () => {
      channel = () => ok({ ...webhook, has_secondary_secret: true })
      mockPOST.mockResolvedValue(problem(403, undefined, 'insufficient permissions'))
      await open()
      await click('clear-secret')
      await click('confirm-action')

      expect(findTestId('confirm-error')!.textContent).toBe('insufficient permissions')
    })
  })

  describe('test', () => {
    const failure = (status: number, error: unknown) =>
      ({ data: undefined, error, response: { status, ok: false, headers: new Headers() } }) as any

    it('sends one test for two clicks and says that it was sent', async () => {
      const answer = hold(mockPOST)
      await open()
      await click('test-channel')
      await click('test-channel')
      expect(mockPOST.mock.calls).toEqual([[`${CHANNEL}/test`, ofChannel]])
      expect((findTestId('test-channel') as HTMLButtonElement).disabled).toBe(true)

      await answer(ok({ success: true }))
      expect(findTestId('test-result')!.textContent).toBe('The test notification was sent.')
      expect(findTestId('test-result')!.getAttribute('role')).toBe('status')
      expect((findTestId('test-channel') as HTMLButtonElement).disabled).toBe(false)
    })

    it('shows what a successful test of a Teams channel does not prove', async () => {
      const note = 'Microsoft accepted the test message. Check that it appeared in Teams.'
      mockPOST.mockResolvedValue(ok({ success: true, note }))
      await open()
      await click('test-channel')

      expect(findTestId('test-result')!.textContent).toBe(note)
    })

    it.each([
      [
        'a failed delivery (502)',
        failure(502, { success: false, error: 'webhook POST: unexpected status 404' }),
        'The test notification was not delivered: webhook POST: unexpected status 404',
      ],
      [
        'a failed delivery without a reason',
        failure(502, { success: false }),
        'The test notification was not delivered.',
      ],
      [
        'a missing signing secret (409)',
        problem(409, undefined, 'signing secret cannot be decrypted with the configured keys'),
        'Nothing was sent: the signing secret of this channel is missing or cannot be read. Rotate the secret, then test again.',
      ],
      ['a proxy that answers 502', failure(502, '<html>Bad Gateway nginx/1.2</html>'), 'Could not test the channel. Please try again.'],
      ['a role that changed', problem(403, undefined, 'insufficient permissions'), 'insufficient permissions'],
    ])('explains %s', async (_case, answer, text) => {
      mockPOST.mockResolvedValue(answer)
      await open()
      await click('test-channel')

      expect(findTestId('test-result')!.textContent).toBe(text)
    })

    it('reports a request that fails without an answer', async () => {
      mockPOST.mockRejectedValue(new Error('connect 10.0.0.5'))
      await open()
      await click('test-channel')

      expect(findTestId('test-result')!.textContent).toBe('Could not test the channel. Please try again.')
    })
  })

  describe('deleting', () => {
    it('asks first, then goes to the list', async () => {
      mockDELETE.mockResolvedValue(ok(undefined))
      await open()
      await click('delete-channel')
      expect(bodyText()).toContain('The signing secret is lost.')
      expect(mockDELETE).not.toHaveBeenCalled()
      await click('confirm-action')

      expect(mockDELETE.mock.calls).toEqual([[CHANNEL, ofChannel]])
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/settings/channels'))
    })

    it('names what still uses the channel, as text', async () => {
      mockDELETE.mockResolvedValue(
        problem(409, undefined, 'channel is used by alert rules "Critical", "<b>KEV</b>" and report "Daily"'),
      )
      await open()
      await click('delete-channel')
      await click('confirm-action')

      expect(findTestId('confirm-error')!.textContent).toBe(
        'channel is used by alert rules "Critical", "<b>KEV</b>" and report "Daily". Remove the channel from them first.',
      )
      expect(router.currentRoute.value.path).toBe('/settings/channels/ch-1')
    })

    it('goes to the list when the channel is already gone', async () => {
      mockDELETE.mockResolvedValue(problem(404, undefined, 'not found'))
      await open()
      await click('delete-channel')
      await click('confirm-action')

      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/settings/channels'))
    })
  })

  describe('deliveries', () => {
    it('lists only those of this channel, with a filter that stays out of the URL', async () => {
      deliveries = () => ok({ items: [makeDelivery({ id: 'd-1', channel_id: 'ch-1' })] })
      await open()

      expect(callsTo(DELIVERIES).at(-1)![1]).toMatchObject({
        params: { path: { org_id: 'org-1' }, query: { channel_id: 'ch-1', limit: 50 } },
      })
      expect(findTestId('delivery-d-1')!.textContent).toContain('Delivered')
      expect(findTestId('channel-filter')).toBeNull()
      expect(callsTo('/orgs/{org_id}/channels')).toHaveLength(0)

      const filter = findTestId('status-filter') as HTMLSelectElement
      filter.value = 'failed'
      filter.dispatchEvent(new Event('change'))
      await flushPromises()

      expect(callsTo(DELIVERIES).at(-1)![1]).toMatchObject({ params: { query: { channel_id: 'ch-1', status: 'failed' } } })
      expect(router.currentRoute.value.fullPath).toBe('/settings/channels/ch-1')
    })
  })
})
