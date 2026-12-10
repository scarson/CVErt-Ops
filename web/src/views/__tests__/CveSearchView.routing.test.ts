// ABOUTME: Tests the CVE search view against a real router, for navigation that reuses the view.
// ABOUTME: Covers filters following query-only route changes and the view's own URL writes.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, RouterView, type Router } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import { routes } from '@/router'
import CveSearchView from '@/views/CveSearchView.vue'

type CVEItem = components['schemas']['CVEItem']

const mockGET = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

function makeCVE(overrides: Partial<CVEItem> = {}): CVEItem {
  return {
    cve_id: 'CVE-2024-12345',
    description_primary: 'Test vulnerability description',
    cvss_v3_score: 9.8,
    epss_score: 0.975,
    severity: 'critical',
    date_modified: '2024-12-15T10:30:00Z',
    date_published: '2024-12-01T00:00:00Z',
    date_first_seen: '2024-12-01T00:00:00Z',
    cwe_ids: ['CWE-502'],
    exploit_available: false,
    in_cisa_kev: false,
    kev_ransomware_use: false,
    cvss_score_diverges: false,
    ...overrides,
  }
}

function mockSuccessResponse(items: CVEItem[], nextCursor?: string) {
  mockGET.mockResolvedValue({
    data: { items, next_cursor: nextCursor },
    error: undefined,
  })
}

function lastQuery(): Record<string, unknown> {
  const calls = mockGET.mock.calls
  const args = calls[calls.length - 1]![1] as { params: { query: Record<string, unknown> } }
  return args.params.query
}

// The view renders inside a RouterView, as in the app, so a navigation between two /cves
// URLs keeps the same component instance.
async function mountAt(url: string) {
  const router: Router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(url)
  await router.isReady()
  const wrapper = mount(RouterView, { global: { plugins: [router] } })
  await flushPromises()
  expect(wrapper.findComponent(CveSearchView).exists()).toBe(true)
  return { router, wrapper }
}

function listCalls(): unknown[][] {
  return mockGET.mock.calls.filter((call) => call[0] === '/cves')
}

describe('CveSearchView with a router', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    mockSuccessResponse([])
  })

  it('clears the filters and pagination when the query is removed from the URL', async () => {
    mockSuccessResponse([makeCVE()], 'cursor-page2')
    const { router, wrapper } = await mountAt('/cves?in_cisa_kev=true&q=x')
    expect(lastQuery()).toHaveProperty('in_cisa_kev', 'true')

    await wrapper.find('[data-testid="next-page"]').trigger('click')
    await flushPromises()
    expect(lastQuery()).toHaveProperty('cursor', 'cursor-page2')

    mockGET.mockClear()
    mockSuccessResponse([])
    await router.push('/cves')
    await flushPromises()

    expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(false)
    expect((wrapper.find('input[type="search"]').element as HTMLInputElement).value).toBe('')
    expect(mockGET).toHaveBeenCalledTimes(1)
    expect(lastQuery()).toEqual({ limit: 25 })
    expect(wrapper.find('[data-testid="prev-page"]').attributes('disabled')).toBeDefined()
  })

  it('discards unsubmitted filter edits when the query is removed from the URL', async () => {
    const { router, wrapper } = await mountAt('/cves?q=openssl')
    await wrapper.find('#kev-only-filter').setValue(true)
    await wrapper.find('#severity-filter').setValue('high')

    mockGET.mockClear()
    await router.push('/cves')
    await flushPromises()

    expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(false)
    expect((wrapper.find('#severity-filter').element as HTMLSelectElement).value).toBe('')
    expect((wrapper.find('input[type="search"]').element as HTMLInputElement).value).toBe('')
    expect(mockGET).toHaveBeenCalledTimes(1)
    expect(lastQuery()).toEqual({ limit: 25 })
  })

  it('discards unsubmitted filter edits on navigation that keeps the filters', async () => {
    const { router, wrapper } = await mountAt('/cves?q=openssl')
    await wrapper.find('#kev-only-filter').setValue(true)

    mockGET.mockClear()
    await router.push('/cves?q=openssl&extra=1')
    await flushPromises()

    expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(false)
    expect((wrapper.find('input[type="search"]').element as HTMLInputElement).value).toBe(
      'openssl',
    )
    expect(mockGET).not.toHaveBeenCalled()
  })

  it('applies filters from a URL the view navigates to while mounted', async () => {
    const { router, wrapper } = await mountAt('/cves')

    mockGET.mockClear()
    await router.push('/cves?kev_ransomware_use=true&severity=high')
    await flushPromises()

    expect(
      (wrapper.find('#ransomware-only-filter').element as HTMLInputElement).checked,
    ).toBe(true)
    expect((wrapper.find('#severity-filter').element as HTMLSelectElement).value).toBe('high')
    expect(mockGET).toHaveBeenCalledTimes(1)
    expect(lastQuery()).toEqual({ limit: 25, kev_ransomware_use: 'true', severity: ['high'] })
  })

  it('fetches once when a search submit rewrites the URL', async () => {
    const { router, wrapper } = await mountAt('/cves')

    mockGET.mockClear()
    const searchInput = wrapper.find('input[type="search"]').element
    await wrapper.find('input[type="search"]').setValue('openssl')
    await wrapper.find('#kev-only-filter').setValue(true)
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(router.currentRoute.value.query).toEqual({ q: 'openssl', in_cisa_kev: 'true' })
    // The form is not rebuilt, so the search box keeps its element and focus.
    expect(wrapper.find('input[type="search"]').element).toBe(searchInput)
    expect(mockGET).toHaveBeenCalledTimes(1)
    expect(lastQuery()).toEqual({ limit: 25, q: 'openssl', in_cisa_kev: 'true' })
  })

  it('starts no CVE list fetch when leaving for a CVE detail page', async () => {
    const { router, wrapper } = await mountAt('/cves?in_cisa_kev=true')

    mockGET.mockClear()
    mockGET.mockResolvedValue({
      data: undefined,
      error: { type: 'about:blank', title: 'Not Found', status: 404 },
    })
    await router.push('/cves/CVE-2024-12345')
    await flushPromises()

    expect(wrapper.findComponent(CveSearchView).exists()).toBe(false)
    expect(listCalls()).toHaveLength(0)
  })
})
