// ABOUTME: Tests for the site admin audit log view against the real API client.
// ABOUTME: Covers each action's outcome, the filters, paging under the applied filters, and the empty and error states.

import { describe, it, expect, beforeEach } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import type { components } from '@/lib/api/schema'
import { Badge } from '@/components/ui/badge'
import AdminAuditLogView from '../AdminAuditLogView.vue'

type Entry = components['schemas']['AuditRow']

const LIST = 'GET /admin/audit-log'

function makeEntry(overrides: Partial<Entry> = {}): Entry {
  return {
    id: 'a-1',
    org_id: 'org-1',
    actor_email: 'alice@example.com',
    action: 'create',
    entity_type: 'watchlist',
    entity_id: 'wl-1',
    success: true,
    created_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

async function mountView() {
  const wrapper = mount(AdminAuditLogView)
  await flushPromises()
  return wrapper
}

async function click(wrapper: VueWrapper, text: string) {
  const button = wrapper.findAll('button').find((b) => b.text() === text)
  if (!button) throw new Error(`no button "${text}"`)
  await button.trigger('click')
  await flushPromises()
}

const entityTypeInput = (wrapper: VueWrapper) => wrapper.get('input[placeholder="Entity type..."]')
const actionInput = (wrapper: VueWrapper) => wrapper.get('input[placeholder="Action..."]')

function lastQuery() {
  return Object.fromEntries(requestsTo(LIST).at(-1)!.searchParams)
}

describe('AdminAuditLogView', () => {
  beforeEach(resetApiServer)

  it('shows whether each action succeeded', async () => {
    respondTo(LIST, () =>
      json({
        items: [makeEntry({ id: 'a-1', success: true }), makeEntry({ id: 'a-2', success: false })],
      }),
    )
    const wrapper = await mountView()

    expect(wrapper.findAll('th').map((th) => th.text())).toContain('Result')
    const results = wrapper
      .findAll('tbody tr')
      .map((row) => row.findAllComponents(Badge).at(-1)!)
      .map((badge) => [badge.text(), badge.props('variant')])
    expect(results).toEqual([
      ['Succeeded', 'outline'],
      ['Failed', 'destructive'],
    ])
  })

  it('names the actor by email, then by ID, then as the system', async () => {
    respondTo(LIST, () =>
      json({
        items: [
          makeEntry({ id: 'a-1' }),
          makeEntry({ id: 'a-2', actor_email: undefined, actor_id: 'user-9' }),
          makeEntry({ id: 'a-3', actor_email: undefined }),
        ],
      }),
    )
    const wrapper = await mountView()
    expect(wrapper.findAll('tbody tr').map((row) => row.findAll('td')[1]!.text())).toEqual([
      'alice@example.com',
      'user-9',
      'System',
    ])
  })

  it('asks for the typed filters only when they are applied', async () => {
    respondTo(LIST, () => json({ items: [makeEntry()] }))
    const wrapper = await mountView()
    expect(lastQuery()).toEqual({ limit: '50' })

    await entityTypeInput(wrapper).setValue('watchlist')
    await actionInput(wrapper).setValue('delete')
    expect(requestsTo(LIST)).toHaveLength(1)

    await click(wrapper, 'Filter')
    expect(lastQuery()).toEqual({ limit: '50', entity_type: 'watchlist', action: 'delete' })
  })

  it('loads the next page under the applied filters, not text typed since', async () => {
    respondTo(LIST, ({ url }) =>
      url.searchParams.get('cursor')
        ? json({ items: [makeEntry({ id: 'a-2', entity_id: 'second' })] })
        : json({ items: [makeEntry({ entity_id: 'first' })], next_cursor: 'c1' }),
    )
    const wrapper = await mountView()
    await entityTypeInput(wrapper).setValue('watchlist')
    await click(wrapper, 'Filter')

    await entityTypeInput(wrapper).setValue('alert_rule')
    await actionInput(wrapper).setValue('delete')
    await click(wrapper, 'Load More')

    expect(lastQuery()).toEqual({ limit: '50', entity_type: 'watchlist', cursor: 'c1' })
    expect(wrapper.text()).toContain('first')
    expect(wrapper.text()).toContain('second')
    expect(wrapper.text()).not.toContain('Load More')
  })

  it('drops a next page that arrives after other filters were applied', async () => {
    let answerPage: (response: Response) => void = () => {}
    respondTo(LIST, ({ url }) => {
      if (url.searchParams.get('cursor')) return new Promise((resolve) => (answerPage = resolve))
      return url.searchParams.get('action')
        ? json({ items: [makeEntry({ id: 'a-3', entity_id: 'filtered' })], next_cursor: 'c2' })
        : json({ items: [makeEntry({ entity_id: 'unfiltered' })], next_cursor: 'c1' })
    })
    const wrapper = await mountView()
    await click(wrapper, 'Load More')
    await actionInput(wrapper).setValue('delete')
    await click(wrapper, 'Filter')

    answerPage(json({ items: [makeEntry({ id: 'a-2', entity_id: 'stale' })] }))
    await flushPromises()

    expect(wrapper.text()).toContain('filtered')
    expect(wrapper.text()).not.toContain('stale')
    // The cursor is still the applied filters' own, and the button works.
    await click(wrapper, 'Load More')
    expect(lastQuery()).toEqual({ limit: '50', action: 'delete', cursor: 'c2' })
  })

  it('offers no further page of the earlier filters when applying others fails', async () => {
    respondTo(LIST, ({ url }) =>
      url.searchParams.get('action')
        ? problemResponse(500)
        : json({ items: [makeEntry()], next_cursor: 'c1' }),
    )
    const wrapper = await mountView()
    expect(wrapper.text()).toContain('Load More')
    await actionInput(wrapper).setValue('delete')
    await click(wrapper, 'Filter')

    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load audit log.')
    expect(wrapper.text()).not.toContain('Load More')
  })

  it('keeps the loaded entries when the next page fails, and can ask for it again', async () => {
    let fails = true
    respondTo(LIST, ({ url }) => {
      if (!url.searchParams.get('cursor')) {
        return json({ items: [makeEntry({ entity_id: 'first' })], next_cursor: 'c1' })
      }
      return fails ? problemResponse(500) : json({ items: [makeEntry({ id: 'a-2', entity_id: 'second' })] })
    })
    const wrapper = await mountView()
    await click(wrapper, 'Load More')
    expect(wrapper.text()).toContain('first')
    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load more audit log entries.')

    fails = false
    await click(wrapper, 'Load More')
    expect(lastQuery()).toEqual({ limit: '50', cursor: 'c1' })
    expect(wrapper.text()).toContain('first')
    expect(wrapper.text()).toContain('second')
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })

  it('says so when nothing matches', async () => {
    respondTo(LIST, () => json({ items: [] }))
    const wrapper = await mountView()
    expect(wrapper.text()).toContain('No audit log entries found.')
  })

  it('shows an error when the log cannot be loaded', async () => {
    respondTo(LIST, () => problemResponse(500))
    const wrapper = await mountView()
    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load audit log.')
    expect(wrapper.text()).not.toContain('No audit log entries found.')
  })
})
