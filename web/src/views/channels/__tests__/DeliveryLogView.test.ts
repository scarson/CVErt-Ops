// ABOUTME: Tests for the delivery log of all channels.
// ABOUTME: Covers the page states, filters in the URL, paging, payloads, org switches and sending again.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import type { components } from '@/lib/api/schema'
import { loseFocus } from '@/__tests__/dom'
import { makeChannel, makeDelivery, makeEmailChannel, ok, problem } from '@/__tests__/fixtures'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { mountAt, signIn } from '@/__tests__/page'
// Imported here so that loading them does not count against the first test's time.
import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'

type DeliveryEntry = components['schemas']['DeliveryEntry']

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
  },
}))

const LIST = '/orgs/{org_id}/deliveries'
const DETAIL = '/orgs/{org_id}/deliveries/{id}'

const failed = makeDelivery({ id: 'd-1', status: 'failed', attempt_count: 4, last_error: 'unexpected status 500' })
const digest = makeDelivery({
  id: 'd-2',
  kind: 'digest',
  channel_id: 'channel-002',
  rule_id: undefined,
  report_id: 'report-001',
})

let wrapper: VueWrapper
let router: Router
let list: () => unknown
let payload: () => unknown
let channels: () => unknown

const page = (items: DeliveryEntry[], next_cursor?: string) => ok({ items, next_cursor })

async function open(url = '/settings/deliveries', role = 'admin') {
  const auth = signIn(role)
  ;({ wrapper, router } = await mountAt(url))
  return auth
}

const listCalls = () =>
  mockGET.mock.calls
    .filter(([path]) => path === LIST)
    .map(([, options]) => (options as { params: { path: object; query: object } }).params)
const lastQuery = () => JSON.parse(JSON.stringify(listCalls().at(-1)!.query))

const byId = (id: string) => wrapper.find(`[data-testid="${id}"]`)
const get = (id: string) => wrapper.get(`[data-testid="${id}"]`)

async function click(id: string) {
  await get(id).trigger('click')
  await flushPromises()
}

async function choose(id: string, value: string) {
  await get(id).setValue(value)
  await flushPromises()
}

describe('DeliveryLogView', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    list = () => page([failed, digest])
    payload = () => ok({ ...failed, payload: { cves: [] } })
    channels = () => ok({ items: [makeChannel(), makeEmailChannel()] })
    mockGET.mockImplementation(async (path) =>
      path === LIST ? list() : path === DETAIL ? payload() : channels(),
    )
  })

  afterEach(() => {
    wrapper.unmount()
  })

  it('says that it is loading, under its heading', async () => {
    list = () => new Promise(() => {})
    await open()

    expect(wrapper.get('h1').text()).toBe('Delivery Log')
    expect(wrapper.text()).toContain('Loading deliveries...')
  })

  it('lists deliveries with their channel and what they came from', async () => {
    await open('/settings/deliveries', 'viewer')

    expect(listCalls()).toHaveLength(1)
    expect(listCalls()[0]!.path).toEqual({ org_id: 'org-1' })
    expect(lastQuery()).toEqual({ limit: 50 })

    const alertRow = get('delivery-d-1')
    expect(alertRow.text()).toContain('Alert')
    expect(alertRow.text()).toContain('Failed')
    expect(alertRow.text()).toContain('4')
    expect(alertRow.text()).toContain('unexpected status 500')
    expect(alertRow.findAll('a').map((a) => [a.text(), a.attributes('href')])).toEqual([
      ['Ops Webhook', '/settings/channels/channel-001'],
      ['Alert rule', '/alert-rules/rule-001'],
    ])
    const digestRow = get('delivery-d-2')
    expect(digestRow.text()).toContain('Digest')
    expect(digestRow.text()).toContain('Delivered')
    expect(digestRow.findAll('a').map((a) => [a.text(), a.attributes('href')])).toEqual([
      ['Security Team', '/settings/channels/channel-002'],
      ['Report', '/reports/report-001'],
    ])
  })

  it('gives the stored count, which leaves out the try that succeeded, as failed tries', async () => {
    list = () => page([makeDelivery({ id: 'd-4', status: 'succeeded', attempt_count: 0 })])
    await open()

    const column = wrapper.findAll('th').findIndex((th) => th.text() === 'Failed tries')
    expect(get('delivery-d-4').findAll('td')[column]!.text()).toBe('0')
  })

  it('names the recipients that an email which reached the others did not reach', async () => {
    const lastError = 'the mail server refused 1 of 3 recipients: left@example.com; the other 2 have the message'
    list = () => page([makeDelivery({ id: 'd-3', status: 'succeeded', attempt_count: 1, last_error: lastError })])
    await open()

    const row = get('delivery-d-3').text()
    expect(row).toContain('Delivered')
    expect(row).toContain(lastError)
    expect(byId('replay-d-3').exists()).toBe(false)
  })

  it('names a channel that is no longer there, without a link', async () => {
    list = () => page([makeDelivery({ id: 'd-3', channel_id: 'gone' })])
    await open()

    expect(get('delivery-d-3').text()).toContain('Deleted channel')
    expect(get('delivery-d-3').findAll('a').map((a) => a.text())).toEqual(['Alert rule'])
  })

  it('shows the deliveries when the channels cannot be loaded, and can load those again', async () => {
    channels = () => problem(500, undefined, 'internal error')
    await open()

    expect(get('channels-error').text()).toContain('Channel names could not be loaded.')
    expect(get('delivery-d-1').findAll('a')[0]!.text()).toBe('View channel')

    channels = () => ok({ items: [makeChannel()] })
    await click('retry-channels')
    expect(byId('channels-error').exists()).toBe(false)
    expect(get('delivery-d-1').text()).toContain('Ops Webhook')
  })

  it('says when nothing was sent yet', async () => {
    list = () => page([])
    await open()

    expect(wrapper.text()).toContain('No deliveries yet')
  })

  it('shows a failure and loads again on request', async () => {
    list = () => problem(500, undefined, 'internal error')
    await open()
    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load deliveries. Please try again.')

    list = () => page([failed])
    await click('retry')
    expect(byId('delivery-d-1').exists()).toBe(true)
  })

  it.each([
    ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'Organization suspended'],
    ['forbidden', problem(403, undefined, 'not a member'), 'You do not have access to this page'],
  ])('shows no controls when it is %s', async (_state, answer, title) => {
    list = () => answer
    await open()

    expect(wrapper.text()).toContain(title)
    expect(wrapper.find('select').exists()).toBe(false)
    expect(byId('next-page').exists()).toBe(false)
  })

  describe('filters', () => {
    it('reads both filters from the URL', async () => {
      await open('/settings/deliveries?status=failed&channel=channel-001')

      expect(lastQuery()).toEqual({ limit: 50, status: 'failed', channel_id: 'channel-001' })
      expect((get('status-filter').element as HTMLSelectElement).value).toBe('failed')
      expect((get('channel-filter').element as HTMLSelectElement).value).toBe('channel-001')
    })

    it('writes a filter to the URL, and follows back and forward', async () => {
      await open()
      await choose('status-filter', 'failed')
      expect(router.currentRoute.value.fullPath).toBe('/settings/deliveries?status=failed')
      expect(lastQuery()).toEqual({ limit: 50, status: 'failed' })

      await choose('channel-filter', 'channel-002')
      expect(lastQuery()).toEqual({ limit: 50, status: 'failed', channel_id: 'channel-002' })

      router.back()
      await vi.waitFor(() => expect(lastQuery()).toEqual({ limit: 50, status: 'failed' }))
      expect(listCalls()).toHaveLength(4)
    })

    it.each(['nonsense', 'toString'])('ignores the status %s, which does not exist', async (status) => {
      await open(`/settings/deliveries?status=${status}`)

      expect(lastQuery()).toEqual({ limit: 50 })
      expect((get('status-filter').element as HTMLSelectElement).value).toBe('')
    })

    it('says that nothing matches, and clears the filters', async () => {
      list = () => page([])
      await open('/settings/deliveries?status=cancelled&channel=gone')
      expect(wrapper.text()).toContain('No deliveries match')
      expect((get('channel-filter').element as HTMLSelectElement).value).toBe('gone')

      list = () => page([failed])
      await click('clear-filters')
      await flushPromises()
      expect(router.currentRoute.value.fullPath).toBe('/settings/deliveries')
      expect(byId('delivery-d-1').exists()).toBe(true)
      expect(document.activeElement).toBe(get('status-filter').element)
    })

    it('sends no request when the page is left', async () => {
      await open('/settings/deliveries?status=failed')
      await router.push('/settings/channels')
      await flushPromises()

      expect(listCalls()).toHaveLength(1)
    })
  })

  describe('paging', () => {
    it('goes to the next page and back', async () => {
      list = () => page([failed], 'c-2')
      await open()
      await click('next-page')
      expect(lastQuery()).toEqual({ limit: 50, cursor: 'c-2' })

      await click('prev-page')
      expect(lastQuery()).toEqual({ limit: 50 })
      expect((get('prev-page').element as HTMLButtonElement).disabled).toBe(true)
    })

    it('starts at the first page after a filter changes', async () => {
      list = () => page([failed], 'c-2')
      await open()
      await click('next-page')
      await choose('status-filter', 'failed')

      expect(lastQuery()).toEqual({ limit: 50, status: 'failed' })
    })
  })

  it.each([
    ['', '/settings/deliveries?status=failed', { limit: 50, status: 'failed' }],
    [' and its channel filter', '/settings/deliveries?status=failed&channel=channel-001', { limit: 50, status: 'failed' }],
  ])('loads once for another org, without the cursor%s', async (_case, url, query) => {
    list = () => page([failed], 'c-2')
    const auth = await open(url)
    await click('next-page')
    const before = listCalls().length

    auth.setActiveOrg('org-2')
    await flushPromises()

    expect(listCalls()).toHaveLength(before + 1)
    expect(listCalls().at(-1)!.path).toEqual({ org_id: 'org-2' })
    expect(lastQuery()).toEqual(query)
    expect(router.currentRoute.value.fullPath).toBe('/settings/deliveries?status=failed')
  })

  describe('payload', () => {
    it('opens under the row as text', async () => {
      payload = () => ok({ ...failed, payload: { title: '<script>alert(1)</script>' } })
      await open('/settings/deliveries', 'viewer')
      expect(get('toggle-d-1').attributes('aria-expanded')).toBe('false')
      await click('toggle-d-1')

      expect(mockGET).toHaveBeenCalledWith(DETAIL, {
        params: { path: { org_id: 'org-1', id: 'd-1' } },
        signal: expect.any(AbortSignal),
      })
      expect(get('toggle-d-1').attributes('aria-expanded')).toBe('true')
      const shown = wrapper.get('pre')
      const controlled = document.getElementById(get('toggle-d-1').attributes('aria-controls')!)
      expect(controlled!.contains(shown.element)).toBe(true)
      expect(shown.text()).toBe('{\n  "title": "<script>alert(1)</script>"\n}')
      expect(wrapper.find('script').exists()).toBe(false)

      await click('toggle-d-1')
      expect(wrapper.find('pre').exists()).toBe(false)
    })

    it('says when it cannot be loaded', async () => {
      payload = () => problem(500, undefined, 'internal error')
      await open()
      await click('toggle-d-1')

      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load the payload. Please try again.')
    })
  })

  describe('sending again', () => {
    it.each(['member', 'viewer'])('is not offered to a %s', async (role) => {
      await open('/settings/deliveries', role)

      expect(byId('replay-d-1').exists()).toBe(false)
    })

    it('is offered for failed deliveries only', async () => {
      list = () =>
        page((['pending', 'processing', 'succeeded', 'failed', 'cancelled'] as const).map((status) =>
          makeDelivery({ id: status, status }),
        ))
      await open()

      expect(wrapper.findAll('button[data-testid^="replay-"]').map((b) => b.attributes('data-testid'))).toEqual([
        'replay-failed',
      ])
    })

    // The server fails such a delivery again, and it counts towards the hourly limit.
    it('is not offered when the channel was deleted', async () => {
      list = () => page([{ ...failed, channel_id: 'gone' }])
      await open()

      expect(get('delivery-d-1').text()).toContain('Deleted channel')
      expect(byId('replay-d-1').exists()).toBe(false)
    })

    it('sends one request, however often it is pressed, and loads the list again', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
      await open()
      const button = get('replay-d-1')
      ;(button.element as HTMLElement).focus()
      await button.trigger('click')
      await button.trigger('click')
      ;(button.element as HTMLButtonElement).disabled = false
      await button.trigger('click')
      expect(mockPOST.mock.calls).toEqual([
        ['/orgs/{org_id}/deliveries/{id}/replay', { params: { path: { org_id: 'org-1', id: 'd-1' } } }],
      ])
      loseFocus()

      list = () => page([{ ...failed, status: 'pending', updated_at: '2025-01-10T09:00:00Z' }, digest])
      answer(ok(undefined))
      await flushPromises()

      expect(listCalls()).toHaveLength(2)
      expect(get('delivery-d-1').text()).toContain('Pending')
      expect(byId('replay-d-1').exists()).toBe(false)
      expect(get('replay-status').text()).toBe('The delivery is queued to be sent again.')
      expect(document.activeElement).toBe(get('toggle-d-1').element)
    })

    it('stops announcing the outcome once other deliveries are shown', async () => {
      mockPOST.mockResolvedValue(ok(undefined))
      await open()
      await click('replay-d-1')
      expect(get('replay-status').text()).not.toBe('')
      await choose('status-filter', 'pending')

      expect(get('replay-status').text()).toBe('')
    })

    it('says nothing in another org about a delivery of the one before', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
      const auth = await open()
      await click('replay-d-1')
      list = () => page([digest])
      auth.setActiveOrg('org-2')
      await flushPromises()
      const loads = listCalls().length
      answer(ok(undefined))
      await flushPromises()

      expect(get('replay-status').text()).toBe('')
      expect(listCalls()).toHaveLength(loads)
    })

    it('is not offered again when the list could not be refreshed', async () => {
      mockPOST.mockResolvedValue(ok(undefined))
      await open()
      list = () => problem(500, undefined, 'internal error')
      await click('replay-d-1')

      expect(get('delivery-d-1').text()).toContain('Failed')
      expect(byId('stale').exists()).toBe(true)
      expect(byId('replay-d-1').exists()).toBe(false)
    })

    it('is offered again once the delivery has failed again', async () => {
      mockPOST.mockResolvedValue(ok(undefined))
      await open()
      list = () => page([{ ...failed, updated_at: '2025-01-10T09:30:00Z' }])
      await click('replay-d-1')

      expect(byId('replay-d-1').exists()).toBe(true)
    })

    it.each([
      ['the hourly limit', problem(429, undefined, 'rate limit exceeded: max 10 replays per hour per org'), 'At most 10 deliveries per hour can be sent again. Try again later.'],
      ['the request limit', problem(429, PROBLEM_RATE_LIMITED, 'too many requests'), 'too many requests'],
      ['a role that changed', problem(403, undefined, 'insufficient permissions'), 'insufficient permissions'],
    ])('explains %s at the row', async (_case, result, text) => {
      mockPOST.mockResolvedValue(result)
      await open()
      await click('replay-d-1')

      expect(get('replay-error-d-1').text()).toBe(text)
      expect(get('replay-error-d-1').attributes('role')).toBe('alert')
      expect((get('replay-d-1').element as HTMLButtonElement).disabled).toBe(false)
      expect(listCalls()).toHaveLength(1)
    })

    it('reports a request that fails without an answer', async () => {
      mockPOST.mockRejectedValue(new Error('network'))
      await open()
      await click('replay-d-1')

      expect(get('replay-error-d-1').text()).toBe('Could not send the delivery again. Please try again.')
    })
  })
})
