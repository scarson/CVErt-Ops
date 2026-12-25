// ABOUTME: Tests for the CVE search view page.
// ABOUTME: Covers API integration, URL state sync, pagination, loading/error states.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import CveSearchView from '@/views/CveSearchView.vue'
import { makeCVEItem as makeCVE } from '@/__tests__/fixtures'

type CVEItem = components['schemas']['CVEItem']

const mockPush = vi.fn<(...args: unknown[]) => unknown>()
const mockReplace = vi.fn<(...args: unknown[]) => unknown>()
let mockRouteQuery: Record<string, string | undefined> = {}

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: Record<string, string | undefined> }>(() => ({
    query: mockRouteQuery,
  })),
  useRouter: vi.fn<() => { push: typeof mockPush; replace: typeof mockReplace }>(() => ({
    push: mockPush,
    replace: mockReplace,
  })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

function mockSuccessResponse(items: CVEItem[], nextCursor?: string) {
  mockGET.mockResolvedValue({
    data: {
      items,
      next_cursor: nextCursor,
    },
    error: undefined,
  })
}

function mockErrorResponse() {
  mockGET.mockResolvedValue({
    data: undefined,
    error: {
      type: 'about:blank',
      title: 'Internal Server Error',
      status: 500,
    },
  })
}

// The client converts a request that never reaches the server into a 503 problem.
function mockNetworkFailure() {
  mockGET.mockResolvedValue({
    data: undefined,
    error: {
      type: 'about:blank',
      title: 'Network Error',
      status: 503,
      detail: 'Could not reach the server. Check your connection and try again.',
    },
  })
}

async function mountView() {
  return mount(CveSearchView)
}

describe('CveSearchView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    mockRouteQuery = {}
    mockSuccessResponse([])
  })

  describe('rendering', () => {
    it('renders the page title', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('CVE Search')
    })

    it('renders the search filters', async () => {
      const wrapper = await mountView()
      await flushPromises()

      const searchInput = wrapper.find('input[type="search"]')
      expect(searchInput.exists()).toBe(true)
    })

    it('renders the results table', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('CVE ID')
      expect(wrapper.text()).toContain('Description')
    })
  })

  describe('API integration', () => {
    it('fetches CVEs on mount', async () => {
      mockSuccessResponse([makeCVE()])
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves',
        expect.objectContaining({
          params: expect.objectContaining({
            query: expect.any(Object),
          }),
        }),
      )
    })

    it('displays fetched CVE results', async () => {
      mockSuccessResponse([
        makeCVE({ cve_id: 'CVE-2024-0001' }),
        makeCVE({ cve_id: 'CVE-2024-0002' }),
      ])
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('CVE-2024-0001')
      expect(wrapper.text()).toContain('CVE-2024-0002')
    })

    it('passes search query to API', async () => {
      mockRouteQuery = { q: 'apache' }
      mockSuccessResponse([])
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves',
        expect.objectContaining({
          params: {
            query: expect.objectContaining({
              q: 'apache',
            }),
          },
        }),
      )
    })

    it('passes severity filter to API', async () => {
      mockRouteQuery = { severity: 'critical' }
      mockSuccessResponse([])
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves',
        expect.objectContaining({
          params: {
            query: expect.objectContaining({
              severity: ['critical'],
            }),
          },
        }),
      )
    })
  })

  describe('search behavior', () => {
    it('performs search when filters emit search event', async () => {
      mockSuccessResponse([])
      const wrapper = await mountView()
      await flushPromises()

      mockGET.mockClear()
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-9999' })])

      await wrapper.find('input[type="search"]').setValue('log4j')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockGET).toHaveBeenCalled()
      expect(wrapper.text()).toContain('CVE-2024-9999')
    })

    it('updates URL query params on search', async () => {
      mockSuccessResponse([])
      const wrapper = await mountView()
      await flushPromises()

      await wrapper.find('input[type="search"]').setValue('openssl')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockReplace).toHaveBeenCalledWith(
        expect.objectContaining({
          query: expect.objectContaining({
            q: 'openssl',
          }),
        }),
      )
    })
  })

  describe('KEV filters', () => {
    function lastQuery(): Record<string, unknown> {
      const calls = mockGET.mock.calls
      const args = calls[calls.length - 1]![1] as { params: { query: Record<string, unknown> } }
      return args.params.query
    }

    it('sends no KEV params by default', async () => {
      await mountView()
      await flushPromises()

      expect(lastQuery()).not.toHaveProperty('in_cisa_kev')
      expect(lastQuery()).not.toHaveProperty('kev_ransomware_use')
    })

    it('sends in_cisa_kev=true when KEV only is checked', async () => {
      const wrapper = await mountView()
      await flushPromises()

      await wrapper.find('#kev-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(lastQuery()).toHaveProperty('in_cisa_kev', 'true')
      expect(lastQuery()).not.toHaveProperty('kev_ransomware_use')
    })

    it('sends kev_ransomware_use=true when ransomware-linked only is checked', async () => {
      const wrapper = await mountView()
      await flushPromises()

      await wrapper.find('#ransomware-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(lastQuery()).toHaveProperty('kev_ransomware_use', 'true')
      expect(lastQuery()).not.toHaveProperty('in_cisa_kev')
    })

    it('drops the KEV params after the checkboxes are unchecked', async () => {
      const wrapper = await mountView()
      await flushPromises()

      await wrapper.find('#kev-only-filter').setValue(true)
      await wrapper.find('#ransomware-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      expect(lastQuery()).toHaveProperty('in_cisa_kev', 'true')
      expect(lastQuery()).toHaveProperty('kev_ransomware_use', 'true')

      await wrapper.find('#kev-only-filter').setValue(false)
      await wrapper.find('#ransomware-only-filter').setValue(false)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(lastQuery()).not.toHaveProperty('in_cisa_kev')
      expect(lastQuery()).not.toHaveProperty('kev_ransomware_use')
    })

    it('writes checked KEV filters to the URL and omits unchecked ones', async () => {
      const wrapper = await mountView()
      await flushPromises()

      await wrapper.find('#ransomware-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockReplace).toHaveBeenLastCalledWith({ query: { kev_ransomware_use: 'true' } })

      await wrapper.find('#ransomware-only-filter').setValue(false)
      await wrapper.find('#kev-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockReplace).toHaveBeenLastCalledWith({ query: { in_cisa_kev: 'true' } })
    })

    it('ignores KEV URL values other than true and removes them from the URL', async () => {
      mockRouteQuery = { q: 'tomcat', in_cisa_kev: 'false', kev_ransomware_use: 'yes' }
      const wrapper = await mountView()
      await flushPromises()

      expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(false)
      expect((wrapper.find('#ransomware-only-filter').element as HTMLInputElement).checked).toBe(
        false,
      )
      expect(lastQuery()).not.toHaveProperty('in_cisa_kev')
      expect(lastQuery()).not.toHaveProperty('kev_ransomware_use')
      expect(mockReplace).toHaveBeenLastCalledWith({ query: { q: 'tomcat' } })
      expect(mockPush).not.toHaveBeenCalled()
    })

    it('initializes the KEV filters from URL query params', async () => {
      mockRouteQuery = { in_cisa_kev: 'true', kev_ransomware_use: 'true' }
      const wrapper = await mountView()
      await flushPromises()

      expect(lastQuery()).toHaveProperty('in_cisa_kev', 'true')
      expect(lastQuery()).toHaveProperty('kev_ransomware_use', 'true')
      expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(true)
      expect((wrapper.find('#ransomware-only-filter').element as HTMLInputElement).checked).toBe(
        true,
      )
    })
  })

  describe('pagination', () => {
    it('shows Next button when next_cursor is present', async () => {
      mockSuccessResponse([makeCVE()], 'cursor-page2')
      const wrapper = await mountView()
      await flushPromises()

      const nextButton = wrapper.find('[data-testid="next-page"]')
      expect(nextButton.exists()).toBe(true)
      expect(nextButton.attributes('disabled')).toBeUndefined()
    })

    it('disables Next button when no next_cursor', async () => {
      mockSuccessResponse([makeCVE()])
      const wrapper = await mountView()
      await flushPromises()

      const nextButton = wrapper.find('[data-testid="next-page"]')
      expect(nextButton.exists()).toBe(true)
      expect(nextButton.attributes('disabled')).toBeDefined()
    })

    it('disables Previous button on first page', async () => {
      mockSuccessResponse([makeCVE()])
      const wrapper = await mountView()
      await flushPromises()

      const prevButton = wrapper.find('[data-testid="prev-page"]')
      expect(prevButton.exists()).toBe(true)
      expect(prevButton.attributes('disabled')).toBeDefined()
    })

    it('navigates to next page when Next is clicked', async () => {
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0001' })], 'cursor-page2')
      const wrapper = await mountView()
      await flushPromises()

      mockGET.mockClear()
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0002' })], 'cursor-page3')

      await wrapper.find('[data-testid="next-page"]').trigger('click')
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves',
        expect.objectContaining({
          params: {
            query: expect.objectContaining({
              cursor: 'cursor-page2',
            }),
          },
        }),
      )
      expect(wrapper.text()).toContain('CVE-2024-0002')
    })

    it('navigates back when Previous is clicked', async () => {
      // First page
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0001' })], 'cursor-page2')
      const wrapper = await mountView()
      await flushPromises()

      // Go to second page
      mockGET.mockClear()
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0002' })], 'cursor-page3')
      await wrapper.find('[data-testid="next-page"]').trigger('click')
      await flushPromises()

      // Go back to first page
      mockGET.mockClear()
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0001' })])
      await wrapper.find('[data-testid="prev-page"]').trigger('click')
      await flushPromises()

      // On first page, cursor should not be in params.
      expect(mockGET).toHaveBeenCalled()
      const callArgs = mockGET.mock.calls[0]![1] as { params: { query: Record<string, unknown> } }
      expect(callArgs.params.query).not.toHaveProperty('cursor')
    })
  })

  describe('error handling', () => {
    it('displays error message on API failure', async () => {
      mockErrorResponse()
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load CVEs')
      expect(wrapper.text()).not.toContain('No CVEs found')
    })

    it('stops loading and shows the error when the request throws', async () => {
      mockGET.mockRejectedValue(new Error('response body is not JSON'))
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load CVEs')
      expect(wrapper.text()).not.toContain('Loading')
      expect(wrapper.text()).not.toContain('No CVEs found')
    })

    it('ignores a superseded search that throws after the current one succeeded', async () => {
      let rejectFirst!: (reason: Error) => void
      mockGET.mockReturnValueOnce(
        new Promise((_, reject) => {
          rejectFirst = reject
        }),
      )
      const wrapper = await mountView()
      mockSuccessResponse([makeCVE({ cve_id: 'CVE-2024-0007' })])
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      rejectFirst(new Error('response body is not JSON'))
      await flushPromises()

      expect(wrapper.text()).toContain('CVE-2024-0007')
      expect(wrapper.text()).not.toContain('Failed to load CVEs')
    })

    it('displays error message on network failure', async () => {
      mockNetworkFailure()
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Could not reach the server. Check your connection and try again.')
    })
  })

  describe('URL state sync', () => {
    it('initializes search from URL query params', async () => {
      mockRouteQuery = { q: 'tomcat', severity: 'high' }
      mockSuccessResponse([])
      const wrapper = await mountView()
      await flushPromises()

      const searchInput = wrapper.find('input[type="search"]')
      expect((searchInput.element as HTMLInputElement).value).toBe('tomcat')
    })
  })
})
