// ABOUTME: Tests for the site admin deliveries view against the real API client.
// ABOUTME: Covers the status filter, the badges, retry, paging, and the empty and error states.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import { cleanupPortals, stubPointerCapture } from '@/__tests__/dom'
import type { components } from '@/lib/api/schema'
import { Badge } from '@/components/ui/badge'
import AdminDeliveriesView from '../AdminDeliveriesView.vue'

const toasts = vi.hoisted(() => ({
  success: vi.fn<(m: string) => void>(),
  error: vi.fn<(m: string) => void>(),
  info: vi.fn<(m: string) => void>(),
}))
vi.mock('vue-sonner', () => ({ toast: toasts }))

type Delivery = components['schemas']['AdminDeliveryRow']

const LIST = 'GET /admin/deliveries'

function makeDelivery(overrides: Partial<Delivery> = {}): Delivery {
  return {
    id: 'd-1',
    org_id: 'org-1',
    channel_id: 'ch-1',
    kind: 'alert',
    status: 'failed',
    attempt_count: 3,
    send_after: '2026-01-01T00:00:00Z',
    last_error: 'webhook returned 500',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

let wrapper: VueWrapper | undefined

async function mountView() {
  wrapper = mount(AdminDeliveriesView, { attachTo: document.body })
  await flushPromises()
  return wrapper
}

async function openStatusFilter(view: VueWrapper) {
  const trigger = view.get('[role="combobox"]').element as HTMLElement
  stubPointerCapture(trigger)
  trigger.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, cancelable: true, button: 0, pointerId: 1 }),
  )
  await flushPromises()
  return [...document.querySelectorAll<HTMLElement>('[role="option"]')]
}

async function chooseStatus(view: VueWrapper, label: string) {
  const option = (await openStatusFilter(view)).find((o) => o.textContent?.trim() === label)
  if (!option) throw new Error(`no status option "${label}"`)
  option.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
  await flushPromises()
}

async function loadMore(view: VueWrapper) {
  await view.findAll('button').find((b) => b.text() === 'Load More')!.trigger('click')
  await flushPromises()
}

describe('AdminDeliveriesView', () => {
  beforeEach(() => {
    resetApiServer()
    vi.clearAllMocks()
  })

  afterEach(() => {
    wrapper?.unmount()
    cleanupPortals()
  })

  describe('status filter', () => {
    it('lists failed deliveries first', async () => {
      respondTo(LIST, () => json({ items: [makeDelivery()] }))
      const view = await mountView()

      expect(requestsTo(LIST).map((url) => url.searchParams.get('status'))).toEqual(['failed'])
      expect(view.text()).toContain('webhook returned 500')
      const cell = (heading: string) =>
        view.findAll('tbody td')[view.findAll('th').findIndex((th) => th.text() === heading)]!.text()
      expect(cell('Kind')).toBe('alert')
      expect(cell('Failed Tries')).toBe('3')
    })

    it('offers every status a delivery can have', async () => {
      respondTo(LIST, () => json({ items: [] }))
      const options = await openStatusFilter(await mountView())

      expect(options.map((o) => o.textContent?.trim())).toEqual([
        'Failed',
        'Pending',
        'Processing',
        'Succeeded',
        'Cancelled',
        'All',
      ])
    })

    it.each([
      ['Pending', 'pending'],
      ['Processing', 'processing'],
      ['Succeeded', 'succeeded'],
      ['Cancelled', 'cancelled'],
      ['All', null],
    ])('asks for the chosen status: %s', async (label, status) => {
      respondTo(LIST, () => json({ items: [] }))
      const view = await mountView()
      await chooseStatus(view, label)

      expect(requestsTo(LIST).at(-1)?.searchParams.get('status')).toBe(status)
    })
  })

  it('marks succeeded and failed deliveries apart from the rest', async () => {
    const statuses = ['succeeded', 'failed', 'pending', 'processing', 'cancelled']
    respondTo(LIST, () => json({ items: statuses.map((status) => makeDelivery({ id: status, status })) }))
    const view = await mountView()

    const variants = view.findAllComponents(Badge).map((b) => [b.text(), b.props('variant')])
    expect(variants).toEqual([
      ['succeeded', 'default'],
      ['failed', 'destructive'],
      ['pending', 'secondary'],
      ['processing', 'secondary'],
      ['cancelled', 'secondary'],
    ])
  })

  // jsdom has no layout, so this checks the classes that let a table cell wrap.
  it('wraps a long error instead of cutting it off', async () => {
    const lastError = 'the mail server refused 1 of 3 recipients: left@example.com; the other 2 have the message'
    respondTo(LIST, () => json({ items: [makeDelivery({ status: 'succeeded', last_error: lastError })] }))
    const view = await mountView()

    const cell = view.findAll('td').find((td) => td.text() === lastError)!
    expect(cell.classes()).toEqual(expect.arrayContaining(['whitespace-normal', 'break-words']))
    expect(cell.classes()).not.toContain('truncate')
  })

  it('says so when there are no deliveries', async () => {
    respondTo(LIST, () => json({ items: [] }))
    const view = await mountView()

    expect(view.text()).toContain('No deliveries found.')
    expect(view.find('table').exists()).toBe(false)
  })

  it('shows an error when the list cannot be loaded', async () => {
    respondTo(LIST, () => problemResponse(500))
    const view = await mountView()

    expect(view.get('[role="alert"]').text()).toBe('Failed to load deliveries.')
    expect(view.text()).not.toContain('No deliveries found.')
  })

  it('adds the next page below the first, with the same status', async () => {
    respondTo(LIST, ({ url }) =>
      url.searchParams.get('cursor')
        ? json({ items: [makeDelivery({ id: 'd-2', last_error: 'second page' })] })
        : json({ items: [makeDelivery({ last_error: 'first page' })], next_cursor: 'c1' }),
    )
    const view = await mountView()
    await loadMore(view)

    expect(requestsTo(LIST).at(-1)?.searchParams.get('status')).toBe('failed')
    expect(view.text()).toContain('first page')
    expect(view.text()).toContain('second page')
    expect(view.text()).not.toContain('Load More')
  })

  it('keeps the answer for the status chosen last when an earlier one arrives after it', async () => {
    const answers: Record<string, (response: Response) => void> = {}
    respondTo(LIST, ({ url }) => {
      const status = url.searchParams.get('status')!
      return new Promise((resolve) => (answers[status] = resolve))
    })
    const view = await mountView()
    await chooseStatus(view, 'Pending')

    answers.pending!(json({ items: [makeDelivery({ status: 'pending', last_error: 'pending row' })] }))
    await flushPromises()
    answers.failed!(json({ items: [makeDelivery({ last_error: 'failed row' })], next_cursor: 'c1' }))
    await flushPromises()

    expect(view.text()).toContain('pending row')
    expect(view.text()).not.toContain('failed row')
    expect(view.text()).not.toContain('Load More')
  })

  it('drops a next page that arrives after another status was chosen', async () => {
    let answerPage: (response: Response) => void = () => {}
    respondTo(LIST, ({ url }) => {
      if (url.searchParams.get('cursor')) return new Promise((resolve) => (answerPage = resolve))
      return url.searchParams.get('status') === 'pending'
        ? json({ items: [makeDelivery({ id: 'd-3', status: 'pending', last_error: 'pending row' })], next_cursor: 'c2' })
        : json({ items: [makeDelivery({ last_error: 'failed row' })], next_cursor: 'c1' })
    })
    const view = await mountView()
    await loadMore(view)
    await chooseStatus(view, 'Pending')
    answerPage(json({ items: [makeDelivery({ id: 'd-2', last_error: 'stale row' })] }))
    await flushPromises()

    expect(view.text()).toContain('pending row')
    expect(view.text()).not.toContain('stale row')
    await loadMore(view)
    expect(requestsTo(LIST).at(-1)?.searchParams.get('cursor')).toBe('c2')
  })

  it('offers no further page of the earlier status when loading another fails', async () => {
    respondTo(LIST, ({ url }) =>
      url.searchParams.get('status') === 'failed'
        ? json({ items: [makeDelivery()], next_cursor: 'c1' })
        : problemResponse(500),
    )
    const view = await mountView()
    await chooseStatus(view, 'Pending')

    expect(view.get('[role="alert"]').text()).toBe('Failed to load deliveries.')
    expect(view.text()).not.toContain('Load More')
  })

  it('keeps the loaded rows when the next page fails, and can ask for it again', async () => {
    let fails = true
    respondTo(LIST, ({ url }) => {
      if (!url.searchParams.get('cursor')) {
        return json({ items: [makeDelivery({ last_error: 'first page' })], next_cursor: 'c1' })
      }
      return fails ? problemResponse(500) : json({ items: [makeDelivery({ id: 'd-2', last_error: 'second page' })] })
    })
    const view = await mountView()
    await loadMore(view)
    expect(view.text()).toContain('first page')
    expect(view.get('[role="alert"]').text()).toBe('Failed to load more deliveries.')

    fails = false
    await loadMore(view)
    expect(requestsTo(LIST).at(-1)?.searchParams.get('cursor')).toBe('c1')
    expect(view.text()).toContain('first page')
    expect(view.text()).toContain('second page')
    expect(view.find('[role="alert"]').exists()).toBe(false)
  })

  it('names the status filter, and each retry button by its delivery', async () => {
    respondTo(LIST, () =>
      json({
        items: [
          makeDelivery({ created_at: '2026-01-01T09:30:00Z' }),
          makeDelivery({ id: 'd-2', kind: 'digest', created_at: '2026-02-03T10:00:00Z' }),
        ],
      }),
    )
    const view = await mountView()

    expect(view.get('[role="combobox"]').attributes('aria-label')).toBe('Status')
    const rows = view.findAll('tbody tr')
    const names = rows.map((row) => row.get('button').attributes('aria-label'))
    // The visible kind and creation time of the row.
    const cells = rows.map((row) => row.findAll('td').map((td) => td.text()))
    expect(names).toEqual([
      `Retry alert delivery created ${cells[0]![4]}`,
      `Retry digest delivery created ${cells[1]![4]}`,
    ])
  })

  it('retries one failed delivery and reloads the list', async () => {
    respondTo(LIST, () => json({ items: [makeDelivery(), makeDelivery({ id: 'd-2', status: 'succeeded' })] }))
    respondTo('POST /admin/deliveries/d-1/retry', () => json({ status: 'retried', delivery_id: 'd-1', rows_affected: 1 }))
    const view = await mountView()

    const rowButtons = view.findAll('tbody button')
    expect(rowButtons).toHaveLength(1)
    await rowButtons[0]!.trigger('click')
    await flushPromises()

    expect(requestsTo('POST /admin/deliveries/d-1/retry')).toHaveLength(1)
    expect(toasts.success).toHaveBeenCalledWith('Delivery retry enqueued')
    expect(requestsTo(LIST)).toHaveLength(2)
  })
})
