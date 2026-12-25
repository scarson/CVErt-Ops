// ABOUTME: Tests for the notification channel list and the creation of a channel.
// ABOUTME: Covers the page states, roles, org switches, both create requests and the secret shown once.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  pressEscape,
  setInputValue,
} from '@/__tests__/dom'
import { makeChannel, makeEmailChannel, ok, problem } from '@/__tests__/fixtures'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_TIER_LIMIT } from '@/lib/api/problems'
import { mountAt, signIn } from '@/__tests__/page'
// Imported here so that loading them does not count against the first test's time.
import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
  },
}))

const SECRET = '5ec7e7aa11bb22cc'

let wrapper: VueWrapper
let router: Router

async function open(role = 'admin') {
  const auth = signIn(role)
  ;({ wrapper, router } = await mountAt('/settings/channels'))
  return auth
}

async function submit() {
  document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }))
  await flushPromises()
}

async function createWebhook() {
  await clickTestId('new-channel')
  await flushPromises()
  await setInputValue('channel-name', 'Ops')
  await setInputValue('webhook-url', 'https://hooks.example.com/secret-path')
  await submit()
}

describe('ChannelListView', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    mockGET.mockResolvedValue(ok({ items: [] }))
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it('says that it is loading, under its heading', async () => {
    mockGET.mockReturnValue(new Promise(() => {}))
    await open()

    expect(wrapper.get('h1').text()).toBe('Notification Channels')
    expect(wrapper.text()).toContain('Loading channels...')
  })

  it('lists each channel with its type and masked destination', async () => {
    mockGET.mockResolvedValue(
      ok({
        items: [
          makeChannel({ id: 'ch-1', name: 'Ops <b>x</b>' }),
          makeChannel({ id: 'ch-2', name: 'Chat', config: { url: 'https://hooks.slack.com/***', format: 'slack' } }),
          makeEmailChannel({ id: 'ch-3', name: 'Team' }),
        ],
      }),
    )
    await open('viewer')

    expect(mockGET.mock.calls).toEqual([
      ['/orgs/{org_id}/channels', { params: { path: { org_id: 'org-1' } }, signal: expect.any(AbortSignal) }],
    ])
    const rows = wrapper.findAll('tbody tr').map((row) => row.findAll('td').map((cell) => cell.text()))
    expect(rows.map((cells) => cells.slice(0, 3))).toEqual([
      ['Ops <b>x</b>', 'Webhook', 'https://hooks.example.com/***'],
      ['Chat', 'Slack', 'https://hooks.slack.com/***'],
      ['Team', 'Email', 'security@example.com'],
    ])
    expect(wrapper.get('tbody a').attributes('href')).toBe('/settings/channels/ch-1')
  })

  it.each([
    ['admin', true],
    ['owner', true],
    ['member', false],
    ['viewer', false],
  ])('offers a %s to create a channel: %s', async (role, offered) => {
    await open(role)

    expect(wrapper.text()).toContain('No notification channels yet')
    expect(findTestId('new-channel') !== null).toBe(offered)
  })

  it('shows a failure and loads again on request', async () => {
    mockGET.mockResolvedValueOnce(problem(500, undefined, 'internal error'))
    await open()
    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load channels. Please try again.')
    expect(findTestId('new-channel')).toBeNull()

    mockGET.mockResolvedValueOnce(ok({ items: [makeChannel({ name: 'Ops' })] }))
    await clickTestId('retry')
    await flushPromises()

    expect(mockGET).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('Ops')
  })

  it.each([
    ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'Organization suspended'],
    ['forbidden', problem(403, undefined, 'not a member'), 'You do not have access to this page'],
  ])('shows no controls when it is %s', async (_state, answer, title) => {
    mockGET.mockResolvedValue(answer)
    await open('owner')

    expect(wrapper.text()).toContain(title)
    expect(findTestId('new-channel')).toBeNull()
  })

  it('loads the channels of another org, and closes the form, when the org changes', async () => {
    const auth = await open()
    await clickTestId('new-channel')
    await flushPromises()
    await setInputValue('webhook-url', 'https://hooks.example.com/secret-path')

    mockGET.mockResolvedValue(ok({ items: [makeChannel({ name: 'Other org' })] }))
    auth.setActiveOrg('org-2')
    await flushPromises()

    expect(mockGET).toHaveBeenLastCalledWith('/orgs/{org_id}/channels', {
      params: { path: { org_id: 'org-2' } },
      signal: expect.any(AbortSignal),
    })
    expect(wrapper.text()).toContain('Other org')
    expect(findTestId('webhook-url')).toBeNull()
  })

  it('shows the signing secret of a new webhook channel once, then opens the channel', async () => {
    mockPOST.mockResolvedValue(ok({ ...makeChannel({ id: 'ch-9' }), signing_secret: SECRET }))
    await open()
    await createWebhook()

    expect(mockPOST.mock.calls).toEqual([
      [
        '/orgs/{org_id}/channels',
        {
          params: { path: { org_id: 'org-1' } },
          body: { name: 'Ops', type: 'webhook', config: { url: 'https://hooks.example.com/secret-path' } },
        },
      ],
    ])
    expect(findTestId('channel-name')).toBeNull()
    expect(getInput('one-time-secret').value).toBe(SECRET)
    expect(router.currentRoute.value.path).toBe('/settings/channels')

    await clickTestId('secret-saved')
    await flushPromises()
    await clickTestId('secret-done')
    await flushPromises()

    // The page is loaded on demand.
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/settings/channels/ch-9'))
    const inputs = [...document.querySelectorAll('input')].map((input) => input.value)
    expect(document.documentElement.outerHTML + inputs.join() + JSON.stringify({ ...localStorage })).not.toContain(SECRET)
  })

  it.each([
    ['another org is opened', (auth: ReturnType<typeof signIn>) => auth.setActiveOrg('org-2')],
    ['the user is signed out', (auth: ReturnType<typeof signIn>) => auth.clearAuth()],
  ])('drops the secret as soon as %s', async (_case, leave) => {
    mockPOST.mockResolvedValue(ok({ ...makeChannel({ id: 'ch-9' }), signing_secret: SECRET }))
    const auth = await open()
    await createWebhook()
    expect(getInput('one-time-secret').value).toBe(SECRET)

    leave(auth)
    await vi.waitFor(() => expect(findTestId('one-time-secret')).toBeNull())
    expect(router.currentRoute.value.path).toBe('/settings/channels')
  })

  it('shows no secret that arrives after another org was opened', async () => {
    let answer!: (result: unknown) => void
    mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    const auth = await open()
    await createWebhook()
    auth.setActiveOrg('org-2')
    await flushPromises()
    answer(ok({ ...makeChannel({ id: 'ch-9' }), signing_secret: SECRET }))
    await flushPromises()

    expect(findTestId('one-time-secret')).toBeNull()
    expect(router.currentRoute.value.path).toBe('/settings/channels')
  })

  it('looks at the list again when the answer to a creation is lost', async () => {
    mockPOST.mockResolvedValue(problem(503, undefined, 'Could not reach the server.'))
    await open()
    mockGET.mockResolvedValue(ok({ items: [makeChannel({ name: 'Ops' })] }))
    await createWebhook()

    expect(findTestId('form-error')!.textContent).toContain('may have been created all the same')
    expect(wrapper.find('tbody').text()).toContain('Ops')
  })

  // Teams checks no signature, so there is nobody to give the secret to.
  it('opens a new Teams channel at once', async () => {
    const config = { url: 'https://a.logic.azure.com/***', format: 'teams' }
    mockPOST.mockResolvedValue(ok({ ...makeChannel({ id: 'ch-7', config }), signing_secret: SECRET }))
    await open()
    await createWebhook()

    expect(findTestId('one-time-secret')).toBeNull()
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/settings/channels/ch-7'))
  })

  it('opens a new email channel at once', async () => {
    mockPOST.mockResolvedValue(ok(makeEmailChannel({ id: 'ch-8' })))
    await open()
    await clickTestId('new-channel')
    await flushPromises()
    await setInputValue('channel-name', 'Team')
    await clickTestId('type-email')
    await flushPromises()
    const recipients = findTestId('recipients') as HTMLTextAreaElement
    recipients.value = 'a@example.com'
    recipients.dispatchEvent(new Event('input'))
    await submit()

    expect(mockPOST.mock.calls[0]![1]).toMatchObject({
      body: { name: 'Team', type: 'email', config: { recipients: ['a@example.com'] } },
    })
    expect(findTestId('one-time-secret')).toBeNull()
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/settings/channels/ch-8'))
  })

  it('keeps the form open with the reason when the tier does not allow the channel', async () => {
    mockPOST.mockResolvedValue(problem(403, PROBLEM_TIER_LIMIT, 'channel type not available for current tier'))
    await open()
    await createWebhook()

    expect(findTestId('form-error')!.textContent).toContain('channel type not available for current tier')
    expect(findTestId('one-time-secret')).toBeNull()
  })

  it('does not close the form while the request runs, and forgets the entries when it closes', async () => {
    let answer!: (result: unknown) => void
    mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    await open()
    await createWebhook()
    await pressEscape()
    await flushPromises()
    expect(findTestId('channel-name')).not.toBeNull()

    answer(problem(422, undefined, 'validation failed'))
    await flushPromises()
    await clickTestId('cancel-channel')
    await flushPromises()
    await clickTestId('confirm-action')
    await flushPromises()
    expect(findTestId('channel-name')).toBeNull()
    expect(bodyText()).not.toContain('secret-path')

    await clickTestId('new-channel')
    await flushPromises()
    expect(getInput('webhook-url').value).toBe('')
  })
})
