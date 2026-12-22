// ABOUTME: Tests for the site admin dashboard against the real API client.
// ABOUTME: Covers the feed health summary in each mix of feed states, the other counts, and the error state.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import type { components } from '@/lib/api/schema'
import AdminDashboardView from '../AdminDashboardView.vue'

vi.mock('vue-router', async () => ({
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

type Feed = components['schemas']['FeedStatusEntry']

const SYNCED = '2026-01-01T00:00:00Z'

function feed(overrides: Partial<Feed> = {}): Feed {
  return { feed_name: 'nvd', consecutive_failures: 0, last_success_at: SYNCED, recent_logs: [], ...overrides }
}
const healthy = () => feed()
const failing = () => feed({ consecutive_failures: 3 })
const neverSynced = () => feed({ last_success_at: undefined })
const paused = () => feed({ paused_at: SYNCED })

async function mountView() {
  const wrapper = mount(AdminDashboardView)
  await flushPromises()
  return wrapper
}

async function feedCard(feeds: Feed[]) {
  respondTo('GET /admin/feeds', () => json({ items: feeds }))
  const wrapper = await mountView()
  return wrapper.get('a[href="/admin/feeds"]').text()
}

describe('AdminDashboardView', () => {
  beforeEach(() => {
    resetApiServer()
    respondTo('GET /admin/orgs', () => json({ items: [{ id: 'org-1' }], next_cursor: 'c1' }))
    respondTo('GET /admin/users', () => json({ items: [{ id: 'u-1' }] }))
    respondTo('GET /admin/feeds', () => json({ items: [healthy()] }))
    respondTo('GET /admin/deliveries', () => json({ items: [] }))
  })

  describe('feed health', () => {
    it('says all healthy when every feed has synced and none is failing', async () => {
      const card = await feedCard([healthy(), healthy()])
      expect(card).toContain('2 / 2')
      expect(card).toContain('All healthy')
    })

    it('does not count a feed that never synced as healthy', async () => {
      const card = await feedCard([healthy(), neverSynced()])
      expect(card).toContain('1 / 2')
      expect(card).toContain('1 never synced')
      expect(card).not.toContain('All healthy')
    })

    it('counts failing feeds', async () => {
      const card = await feedCard([healthy(), failing(), failing()])
      expect(card).toContain('1 / 3')
      expect(card).toContain('2 failing')
      expect(card).not.toContain('All healthy')
    })

    it('leaves paused feeds out of the enabled feeds and counts them apart', async () => {
      const card = await feedCard([healthy(), paused(), feed({ paused_at: SYNCED, consecutive_failures: 4 })])
      expect(card).toContain('1 / 1')
      expect(card).toContain('All healthy')
      expect(card).toContain('2 paused')
      expect(card).not.toContain('failing')
    })

    it('names every state that is present', async () => {
      const card = await feedCard([healthy(), failing(), neverSynced(), paused()])
      expect(card).toContain('1 / 3')
      expect(card).toContain('1 failing')
      expect(card).toContain('1 never synced')
      expect(card).toContain('1 paused')
      expect(card).not.toContain('All healthy')
    })

    it('does not say all healthy when every feed is paused', async () => {
      const card = await feedCard([paused()])
      expect(card).toContain('1 paused')
      expect(card).not.toContain('All healthy')
    })

    it('says there is no feed data when no feed is listed', async () => {
      const card = await feedCard([])
      expect(card).toContain('No feed data yet')
      expect(card).not.toContain('All healthy')
    })
  })

  it('shows the other counts and asks for failed deliveries only', async () => {
    respondTo('GET /admin/deliveries', () => json({ items: [{ id: 'd-1' }], next_cursor: 'c1' }))
    const wrapper = await mountView()

    expect(wrapper.get('a[href="/admin/orgs"]').text()).toContain('1+')
    expect(wrapper.get('a[href="/admin/users"]').text()).toMatch(/1$/)
    expect(wrapper.get('a[href="/admin/deliveries"]').text()).toContain('Needs attention')
    expect(requestsTo('GET /admin/deliveries')[0]?.searchParams.get('status')).toBe('failed')
  })

  it('says none when no delivery has failed', async () => {
    const wrapper = await mountView()
    expect(wrapper.get('a[href="/admin/deliveries"]').text()).toContain('None')
  })

  it.each(['/admin/orgs', '/admin/users', '/admin/feeds', '/admin/deliveries'])(
    'shows an error and no counts when %s cannot be loaded',
    async (path) => {
      respondTo(`GET ${path}`, () => problemResponse(500))
      const wrapper = await mountView()

      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load dashboard data.')
      expect(wrapper.find('a').exists()).toBe(false)
    },
  )
})
