// ABOUTME: Tests for the site admin feed status view against the real API client.
// ABOUTME: Covers the status badges, the poll that keeps the table in place, the controls, and the empty and error states.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import type { components } from '@/lib/api/schema'
import { Badge } from '@/components/ui/badge'
import AdminFeedsView from '../AdminFeedsView.vue'

const toasts = vi.hoisted(() => ({
  success: vi.fn<(m: string) => void>(),
  error: vi.fn<(m: string) => void>(),
  info: vi.fn<(m: string) => void>(),
}))
vi.mock('vue-sonner', () => ({ toast: toasts }))

type Feed = components['schemas']['FeedStatusEntry']

const LIST = 'GET /admin/feeds'
const POLL_MS = 30_000

function makeFeed(overrides: Partial<Feed> = {}): Feed {
  return {
    feed_name: 'nvd',
    consecutive_failures: 0,
    last_success_at: '2026-01-01T00:00:00Z',
    recent_logs: [
      {
        id: 'log-1',
        started_at: '2026-01-01T00:00:00Z',
        status: 'success',
        items_fetched: 12,
        items_upserted: 7,
      },
    ],
    ...overrides,
  }
}

let wrapper: VueWrapper | undefined

async function mountView() {
  wrapper = mount(AdminFeedsView, { attachTo: document.body })
  await vi.advanceTimersByTimeAsync(0)
  return wrapper
}

function button(view: VueWrapper, text: string) {
  const found = view.findAll('button').find((b) => b.text() === text)
  if (!found) throw new Error(`no button "${text}"`)
  return found
}

describe('AdminFeedsView', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout'] })
    resetApiServer()
    vi.clearAllMocks()
  })

  afterEach(() => {
    wrapper?.unmount()
    vi.useRealTimers()
  })

  it('names each feed state', async () => {
    respondTo(LIST, () =>
      json({
        items: [
          makeFeed({ feed_name: 'a' }),
          makeFeed({ feed_name: 'b', consecutive_failures: 2 }),
          makeFeed({ feed_name: 'c', last_success_at: undefined }),
          makeFeed({ feed_name: 'd', consecutive_failures: 2, paused_at: '2026-01-02T00:00:00Z' }),
        ],
      }),
    )
    const view = await mountView()

    expect(view.findAllComponents(Badge).map((b) => [b.text(), b.props('variant')])).toEqual([
      ['Healthy', 'default'],
      ['Failing', 'destructive'],
      ['Never Synced', 'secondary'],
      ['Paused', 'secondary'],
    ])
  })

  describe('poll', () => {
    it('shows a loading message only until the first answer', async () => {
      let answer: (response: Response) => void = () => {}
      respondTo(LIST, () => new Promise<Response>((resolve) => (answer = resolve)))
      const view = await mountView()
      expect(view.text()).toContain('Loading feed status...')

      answer(json({ items: [makeFeed()] }))
      await vi.advanceTimersByTimeAsync(0)
      expect(view.text()).not.toContain('Loading feed status...')

      await vi.advanceTimersByTimeAsync(POLL_MS)
      expect(requestsTo(LIST)).toHaveLength(2)
      expect(view.text()).not.toContain('Loading feed status...')
      expect(view.text()).toContain('nvd')
    })

    it('updates the rows in place, so focus and an open log stay', async () => {
      respondTo(LIST, () => json({ items: [makeFeed()] }))
      const view = await mountView()
      const toggle = view.get('button[aria-label="Toggle logs for nvd"]').element as HTMLButtonElement
      toggle.click()
      toggle.focus()
      const table = view.get('table').element

      respondTo(LIST, () => json({ items: [makeFeed({ consecutive_failures: 5, last_error: 'timed out' })] }))
      await vi.advanceTimersByTimeAsync(POLL_MS)

      expect(view.text()).toContain('timed out')
      expect(view.get('table').element).toBe(table)
      expect(document.activeElement).toBe(toggle)
      expect(view.text()).toContain('12 fetched, 7 upserted')
    })

    it('keeps the last rows and says so when a poll fails, until one succeeds', async () => {
      respondTo(LIST, () => json({ items: [makeFeed()] }))
      const view = await mountView()

      respondTo(LIST, () => problemResponse(500))
      await vi.advanceTimersByTimeAsync(POLL_MS)
      expect(view.get('[role="alert"]').text()).toBe(
        'Failed to refresh feed status. Showing the last answer received.',
      )
      expect(view.text()).toContain('nvd')

      respondTo(LIST, () => json({ items: [makeFeed()] }))
      await vi.advanceTimersByTimeAsync(POLL_MS)
      expect(view.find('[role="alert"]').exists()).toBe(false)
    })

    it.each([
      ['an older list', () => json({ items: [makeFeed()] })],
      ['an older failure', () => problemResponse(500)],
    ])('drops %s that arrives after the list loaded by an action', async (_, older) => {
      respondTo(LIST, () => json({ items: [makeFeed()] }))
      respondTo('POST /admin/feeds/nvd/pause', () => json({ status: 'paused' }))
      const view = await mountView()

      let answerPoll: (response: Response) => void = () => {}
      respondTo(LIST, () => new Promise<Response>((resolve) => (answerPoll = resolve)))
      await vi.advanceTimersByTimeAsync(POLL_MS)
      respondTo(LIST, () => json({ items: [makeFeed({ paused_at: '2026-01-02T00:00:00Z' })] }))
      await button(view, 'Pause').trigger('click')
      await vi.advanceTimersByTimeAsync(0)
      expect(view.getComponent(Badge).text()).toBe('Paused')

      answerPoll(older())
      await vi.advanceTimersByTimeAsync(0)
      expect(view.getComponent(Badge).text()).toBe('Paused')
      expect(view.find('[role="alert"]').exists()).toBe(false)
    })

    it('shows each answer of a server slower than the poll', async () => {
      const answers: ((response: Response) => void)[] = []
      respondTo(LIST, () => new Promise<Response>((resolve) => answers.push(resolve)))
      const view = await mountView()
      await vi.advanceTimersByTimeAsync(POLL_MS)
      expect(answers).toHaveLength(2)

      answers[0]!(json({ items: [makeFeed()] }))
      await vi.advanceTimersByTimeAsync(0)
      expect(view.text()).toContain('nvd')
    })

    it('stops when the view is left', async () => {
      respondTo(LIST, () => json({ items: [makeFeed()] }))
      const view = await mountView()
      view.unmount()
      wrapper = undefined

      await vi.advanceTimersByTimeAsync(POLL_MS * 2)
      expect(requestsTo(LIST)).toHaveLength(1)
    })
  })

  it('shows an error and no table when the first load fails, then recovers on a poll', async () => {
    respondTo(LIST, () => problemResponse(500))
    const view = await mountView()
    expect(view.get('[role="alert"]').text()).toBe('Failed to load feed status.')
    expect(view.find('table').exists()).toBe(false)
    expect(view.text()).not.toContain('No feed data yet')

    respondTo(LIST, () => json({ items: [makeFeed()] }))
    await vi.advanceTimersByTimeAsync(POLL_MS)
    expect(view.find('[role="alert"]').exists()).toBe(false)
    expect(view.text()).toContain('nvd')
  })

  it('says so when no feed has data', async () => {
    respondTo(LIST, () => json({ items: [] }))
    const view = await mountView()
    expect(view.text()).toContain('No feed data yet')
  })

  it('pauses a feed and then offers to resume it', async () => {
    respondTo(LIST, () => json({ items: [makeFeed()] }))
    respondTo('POST /admin/feeds/nvd/pause', () => {
      respondTo(LIST, () => json({ items: [makeFeed({ paused_at: '2026-01-02T00:00:00Z' })] }))
      return json({ status: 'paused' })
    })
    const view = await mountView()
    await button(view, 'Pause').trigger('click')
    await flushPromises()
    await vi.advanceTimersByTimeAsync(0)

    expect(toasts.success).toHaveBeenCalledWith('nvd paused')
    expect(button(view, 'Resume').exists()).toBe(true)
  })
})
