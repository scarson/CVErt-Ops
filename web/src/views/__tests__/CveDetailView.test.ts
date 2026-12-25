// ABOUTME: Tests for the CVE detail view page.
// ABOUTME: Covers API integration, score cards, KEV details, references, affected products, fix status, 404 handling, and loading states.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import CveDetailView from '@/views/CveDetailView.vue'

type CVEDetail = components['schemas']['CVEDetail']
type CVESourceResponse = components['schemas']['CVESourceResponse']
type CVEFixStatus = components['schemas']['CVEFixStatus']

let mockRouteParams: Record<string, string> = {}

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { params: Record<string, string>; query: Record<string, unknown> }>(() => ({
    params: mockRouteParams,
    query: {},
  })),
  useRouter: vi.fn<
    () => { push: (...args: unknown[]) => unknown; back: (...args: unknown[]) => unknown }
  >(() => ({
    push: vi.fn<(...args: unknown[]) => unknown>(),
    back: vi.fn<(...args: unknown[]) => unknown>(),
  })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(path: string, ...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (path: string, ...args: unknown[]) => mockGET(path, ...args),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

function makeCVEDetail(overrides: Partial<CVEDetail> = {}): CVEDetail {
  return {
    cve_id: 'CVE-2024-12345',
    affected_cpe_matches: [],
    cna_affected: [],
    description_primary: 'A critical vulnerability in Apache Log4j allows remote code execution.',
    cvss_v3_score: 9.8,
    cvss_v3_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cvss_v4_score: undefined,
    cvss_v4_vector: undefined,
    epss_score: 0.975,
    severity: 'critical',
    status: 'Published',
    date_modified: '2024-12-15T10:30:00Z',
    date_published: '2024-12-01T00:00:00Z',
    date_first_seen: '2024-12-01T00:00:00Z',
    cwe_ids: ['CWE-502', 'CWE-917'],
    exploit_available: true,
    in_cisa_kev: true,
    kev_ransomware_use: false,
    cvss_score_diverges: false,
    affected_cpes: [
      { cpe: 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*', cpe_normalized: 'apache log4j 2.14.1' },
    ],
    affected_packages: [
      {
        ecosystem: 'Maven',
        package_name: 'org.apache.logging.log4j:log4j-core',
        introduced: '2.0',
        fixed: '2.17.1',
        range_type: 'SEMVER',
      },
    ],
    references: [
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345', tags: ['third-party-advisory'] },
      { url: 'https://github.com/advisories/GHSA-xxxx-xxxx-xxxx', tags: ['patch'] },
    ],
    ...overrides,
  }
}

function makeSources(overrides: Partial<CVESourceResponse>[] = []): CVESourceResponse[] {
  const defaults: CVESourceResponse[] = [
    {
      source_name: 'nvd',
      ingested_at: '2024-12-15T10:30:00Z',
      source_date_modified: '2024-12-14T08:00:00Z',
      source_id: 'CVE-2024-12345',
      source_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345',
      normalized_json: { description: 'NVD description', cvss_v3_score: 9.8 },
    },
    {
      source_name: 'mitre',
      ingested_at: '2024-12-15T09:00:00Z',
      source_date_modified: '2024-12-13T08:00:00Z',
      source_id: 'CVE-2024-12345',
      source_url: 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-12345',
      normalized_json: { description: 'MITRE description' },
    },
  ]
  if (overrides.length > 0) {
    return overrides.map((o, i) => ({ ...defaults[i % defaults.length]!, ...o }))
  }
  return defaults
}

function mockCveResponse(detail: CVEDetail) {
  mockGET.mockImplementation((path: string) => {
    if (path === '/cves/{cve_id}') {
      return Promise.resolve({ data: detail, error: undefined })
    }
    if (path === '/cves/{cve_id}/sources') {
      return Promise.resolve({
        data: { sources: makeSources() },
        error: undefined,
      })
    }
    if (path === '/cves/{cve_id}/fix-status') {
      return Promise.resolve({ data: makeFixStatus(), error: undefined })
    }
    return Promise.resolve({ data: undefined, error: { status: 404 } })
  })
}

function makeFixStatus(): CVEFixStatus {
  return {
    cve_id: 'CVE-2024-12345',
    cve_status: 'Published',
    published: '2024-12-01T00:00:00Z',
    releases: [
      {
        distribution: 'Debian',
        release: '12',
        ecosystem: 'Debian:12',
        status: 'fixed',
        lists_fixes_only: false,
        packages: [
          {
            name: 'apache-log4j2',
            package_kind: 'source',
            source: 'osv',
            status: 'fixed',
            fixed_version: '2.17.1-1~deb12u1',
            fixed_at: '2024-12-20T00:00:00Z',
            fixed_at_source: 'distribution_advisory',
            advisory_ids: ['DSA-9999-1'],
          },
        ],
        days_unfixed: null,
      },
    ],
    sources_unavailable: [],
  }
}

function mock404Response() {
  mockGET.mockImplementation(() =>
    Promise.resolve({
      data: undefined,
      error: { type: 'about:blank', title: 'Not Found', status: 404 },
    }),
  )
}

function mockErrorResponse() {
  mockGET.mockImplementation(() =>
    Promise.resolve({
      data: undefined,
      error: { type: 'about:blank', title: 'Internal Server Error', status: 500 },
    }),
  )
}

// The client converts a request that never reaches the server into a 503 problem.
const NETWORK_FAILURE = {
  data: undefined,
  error: {
    type: 'about:blank',
    title: 'Network Error',
    status: 503,
    detail: 'Could not reach the server. Check your connection and try again.',
  },
}

async function mountView() {
  return mount(CveDetailView)
}

// The value shown by the score card with the given label.
function scoreValue(wrapper: Awaited<ReturnType<typeof mountView>>, label: string) {
  return wrapper
    .findAll('[data-testid="score-card"]')
    .find((card) => card.find('span').text() === label)
    ?.find('[data-testid="score-value"]')
    .text()
}

describe('CveDetailView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    mockRouteParams = { cveId: 'CVE-2024-12345' }
    mockCveResponse(makeCVEDetail())
  })

  describe('header', () => {
    const originalTZ = process.env.TZ

    afterEach(() => {
      if (originalTZ === undefined) delete process.env.TZ
      else process.env.TZ = originalTZ
    })

    it('displays the CVE ID as page title', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.find('h1').text()).toBe('CVE-2024-12345')
    })

    it('displays the status badge', async () => {
      const wrapper = await mountView()
      await flushPromises()

      const header = wrapper.find('h1').element.parentElement!
      expect(header.querySelector('[data-slot="badge"]')?.textContent?.trim()).toBe('Published')
    })

    it('displays published and modified dates', async () => {
      process.env.TZ = 'UTC'
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Published: Dec 1, 2024')
      expect(wrapper.text()).toContain('Modified: Dec 15, 2024')
    })
  })

  describe('score cards', () => {
    it('displays CVSS score', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(scoreValue(wrapper, 'CVSS')).toBe('9.8')
    })

    it('displays EPSS score as percentage', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('97.5%')
    })

    it('displays KEV status', async () => {
      const wrapper = await mountView()
      await flushPromises()

      // CVE is in KEV, should show "Yes"
      expect(scoreValue(wrapper, 'KEV')).toBe('Yes')
    })

    it('shows N/A for missing CVSS score', async () => {
      mockCveResponse(makeCVEDetail({ cvss_v3_score: undefined, cvss_v4_score: undefined }))
      const wrapper = await mountView()
      await flushPromises()

      const scoreCards = wrapper.findAll('[data-testid="score-card"]')
      const cvssCard = scoreCards.find((c) => c.text().includes('CVSS'))
      expect(cvssCard?.text()).toContain('N/A')
    })

    it('shows N/A for missing EPSS score', async () => {
      mockCveResponse(makeCVEDetail({ epss_score: undefined }))
      const wrapper = await mountView()
      await flushPromises()

      const scoreCards = wrapper.findAll('[data-testid="score-card"]')
      const epssCard = scoreCards.find((c) => c.text().includes('EPSS'))
      expect(epssCard?.text()).toContain('N/A')
    })

    it('shows exploit availability', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(scoreValue(wrapper, 'Exploit')).toBe('Yes')
    })
  })

  describe('KEV details', () => {
    const originalTZ = process.env.TZ

    afterEach(() => {
      if (originalTZ === undefined) delete process.env.TZ
      else process.env.TZ = originalTZ
    })

    it('shows ransomware use and both KEV dates when set', async () => {
      mockCveResponse(
        makeCVEDetail({
          kev_ransomware_use: true,
          kev_date_added: '2021-12-10',
          kev_due_date: '2021-12-24',
        }),
      )
      const wrapper = await mountView()
      await flushPromises()

      const details = wrapper.find('[data-testid="kev-details"]')
      expect(details.exists()).toBe(true)
      expect(details.text()).toContain('Used in ransomware campaigns')
      expect(details.text()).toContain('Added to KEV: Dec 10, 2021')
      expect(details.text()).toContain('CISA due date: Dec 24, 2021')
    })

    it('shows the KEV dates without the ransomware line when no ransomware use is known', async () => {
      mockCveResponse(
        makeCVEDetail({
          kev_ransomware_use: false,
          kev_date_added: '2021-12-10',
          kev_due_date: '2021-12-24',
        }),
      )
      const wrapper = await mountView()
      await flushPromises()

      const details = wrapper.find('[data-testid="kev-details"]')
      expect(details.text()).not.toContain('ransomware')
      expect(details.text()).toContain('Added to KEV: Dec 10, 2021')
      expect(details.text()).toContain('CISA due date: Dec 24, 2021')
    })

    it('hides KEV details when the CVE is not in KEV', async () => {
      mockCveResponse(makeCVEDetail({ in_cisa_kev: false, kev_ransomware_use: false }))
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="kev-details"]').exists()).toBe(false)
      const text = wrapper.text()
      expect(text).not.toContain('Used in ransomware campaigns')
      expect(text).not.toContain('Added to KEV')
      expect(text).not.toContain('CISA due date')
    })

    it('shows the stored KEV calendar dates in a time zone west of UTC', async () => {
      process.env.TZ = 'America/Los_Angeles'
      // Precondition: local-time formatting of a UTC-midnight date shows the previous day here.
      expect(
        new Date('2021-12-10').toLocaleDateString('en-US', {
          year: 'numeric',
          month: 'short',
          day: 'numeric',
        }),
      ).toBe('Dec 9, 2021')

      mockCveResponse(
        makeCVEDetail({ kev_date_added: '2021-12-10', kev_due_date: '2021-12-24' }),
      )
      const wrapper = await mountView()
      await flushPromises()

      const details = wrapper.find('[data-testid="kev-details"]')
      expect(details.text()).toContain('Added to KEV: Dec 10, 2021')
      expect(details.text()).toContain('CISA due date: Dec 24, 2021')
    })
  })

  describe('description', () => {
    it('displays the full CVE description', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('A critical vulnerability in Apache Log4j')
    })

    it('shows placeholder when no description', async () => {
      mockCveResponse(makeCVEDetail({ description_primary: undefined }))
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No description available')
    })
  })

  describe('CWE IDs', () => {
    it('displays CWE IDs', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('CWE-502')
      expect(wrapper.text()).toContain('CWE-917')
    })
  })

  describe('affected products', () => {
    it('displays affected packages', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('org.apache.logging.log4j:log4j-core')
      expect(wrapper.text()).toContain('Maven')
    })

    it('displays NVD CPE matches and the products the CNA lists', async () => {
      mockCveResponse(
        makeCVEDetail({
          affected_packages: [],
          affected_cpe_matches: [
            {
              cpe: 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',
              cpe_normalized: 'cpe:2.3:a:apache:log4j',
              version_end_excluding: '2.15.0',
            },
          ],
          cna_affected: [{ vendor: 'Apache', product: 'Log4j2', versions: [] }],
        }),
      )
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.find('[data-testid="cpe-match"]').text()).toContain('2.15.0')
      expect(wrapper.find('[data-testid="cna-affected"]').text()).toContain('Apache Log4j2')
      expect(wrapper.text()).not.toContain('No affected products listed')
    })

    it('does not present every CPE the sources name as affected', async () => {
      const wrapper = await mountView()
      await flushPromises()

      const cpe = 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*'
      expect(wrapper.find('[data-testid="named-cpes"]').text()).toContain(cpe)
      expect(wrapper.find('[data-testid="cpe-match"]').exists()).toBe(false)
    })

    it('shows empty state when no affected products', async () => {
      mockCveResponse(makeCVEDetail({ affected_packages: [], affected_cpes: [] }))
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No affected products listed')
    })
  })

  describe('references', () => {
    it('displays reference URLs as links', async () => {
      const wrapper = await mountView()
      await flushPromises()

      const links = wrapper.findAll('a[target="_blank"]')
      const urls = links.map((l) => l.attributes('href'))
      expect(urls).toContain('https://nvd.nist.gov/vuln/detail/CVE-2024-12345')
      expect(urls).toContain('https://github.com/advisories/GHSA-xxxx-xxxx-xxxx')
    })

    it('shows reference tags as badges', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('third-party-advisory')
      expect(wrapper.text()).toContain('patch')
    })

    it('shows empty state when no references', async () => {
      mockCveResponse(makeCVEDetail({ references: [] }))
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('No references listed')
    })
  })

  describe('source comparison', () => {
    it('fetches sources from the API', async () => {
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves/{cve_id}/sources',
        expect.objectContaining({
          params: { path: { cve_id: 'CVE-2024-12345' } },
        }),
      )
    })

    it('renders source tabs', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('NVD')
      expect(wrapper.text()).toContain('MITRE')
    })
  })

  describe('fix status by distribution', () => {
    it('fetches the fix status from the API', async () => {
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves/{cve_id}/fix-status',
        expect.objectContaining({
          params: { path: { cve_id: 'CVE-2024-12345' } },
        }),
      )
    })

    it('renders the fix status section', async () => {
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Fix status by distribution')
      const release = wrapper.find('[data-testid="fix-status-release"]')
      expect(release.exists()).toBe(true)
      expect(release.text()).toContain('apache-log4j2')
      expect(release.text()).toContain('2.17.1-1~deb12u1')
    })

    it('shows a quiet error and keeps the rest of the page when the fix status fails', async () => {
      mockGET.mockImplementation((path: string) => {
        if (path === '/cves/{cve_id}') {
          return Promise.resolve({ data: makeCVEDetail(), error: undefined })
        }
        if (path === '/cves/{cve_id}/sources') {
          return Promise.resolve({ data: { sources: makeSources() }, error: undefined })
        }
        return Promise.resolve({
          data: undefined,
          error: { type: 'about:blank', title: 'Internal Server Error', status: 500 },
        })
      })
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Fix status could not be loaded.')
      expect(wrapper.text()).not.toContain('Loading fix status')
      expect(wrapper.text()).toContain('A critical vulnerability in Apache Log4j')
      expect(wrapper.text()).toContain('NVD')
    })

    it('shows a quiet error when the fix-status request throws', async () => {
      mockGET.mockImplementation((path: string) => {
        if (path === '/cves/{cve_id}') {
          return Promise.resolve({ data: makeCVEDetail(), error: undefined })
        }
        if (path === '/cves/{cve_id}/sources') {
          return Promise.resolve({ data: { sources: makeSources() }, error: undefined })
        }
        return Promise.reject(new Error('response body is not JSON'))
      })
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Fix status could not be loaded.')
      expect(wrapper.text()).not.toContain('Loading fix status')
      expect(wrapper.text()).toContain('A critical vulnerability in Apache Log4j')
    })
  })

  describe('loading state', () => {
    it('shows loading indicator while fetching', async () => {
      // Don't resolve the promises immediately
      mockGET.mockImplementation(
        () => new Promise(() => {}), // Never resolves
      )
      const wrapper = await mountView()

      expect(wrapper.text()).toContain('Loading')
    })
  })

  describe('404 handling', () => {
    it('shows not found message when CVE does not exist', async () => {
      mock404Response()
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('CVE not found')
    })
  })

  describe('error handling', () => {
    it('shows error message on API failure', async () => {
      mockErrorResponse()
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to load CVE')
    })

    it('shows error message on network failure', async () => {
      mockGET.mockResolvedValue(NETWORK_FAILURE)
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).toContain('Could not reach the server. Check your connection and try again.')
    })

    it('shows the error message when the CVE request throws', async () => {
      mockGET.mockImplementation((path: string) => {
        if (path === '/cves/{cve_id}') {
          return Promise.reject(new Error('response body is not JSON'))
        }
        return Promise.resolve({ data: undefined, error: { status: 404 } })
      })
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).not.toContain('Loading CVE details')
      expect(wrapper.text()).toContain('Failed to load CVE details. Please try again.')
    })

    it('stops loading sources on network failure', async () => {
      mockGET.mockImplementation((path: string) => {
        if (path === '/cves/{cve_id}') {
          return Promise.resolve({ data: makeCVEDetail(), error: undefined })
        }
        return Promise.resolve(NETWORK_FAILURE)
      })
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).not.toContain('Loading sources')
      expect(wrapper.text()).toContain('Source data could not be loaded.')
    })

    it('stops loading sources when the sources request throws', async () => {
      mockGET.mockImplementation((path: string) => {
        if (path === '/cves/{cve_id}') {
          return Promise.resolve({ data: makeCVEDetail(), error: undefined })
        }
        if (path === '/cves/{cve_id}/sources') {
          return Promise.reject(new Error('response body is not JSON'))
        }
        return Promise.resolve({ data: makeFixStatus(), error: undefined })
      })
      const wrapper = await mountView()
      await flushPromises()

      expect(wrapper.text()).not.toContain('Loading sources')
      expect(wrapper.text()).toContain('Source data could not be loaded.')
      expect(wrapper.text()).toContain('A critical vulnerability in Apache Log4j')
    })
  })

  describe('stale response protection', () => {
    it('discards stale response when fetchCve is called again before previous resolves', async () => {
      // Mount with initial data
      mockGET.mockResolvedValueOnce({ data: makeCVEDetail({ cve_id: 'CVE-2024-12345' }) })
      mockGET.mockResolvedValueOnce({ data: { sources: makeSources() }, error: undefined })

      const wrapper = mount(CveDetailView)
      await flushPromises()

      expect(wrapper.text()).toContain('CVE-2024-12345')

      // Set up a slow response (will become stale)
      let resolveStale: (v: unknown) => void
      const stalePromise = new Promise((resolve) => {
        resolveStale = resolve
      })
      mockGET.mockReturnValueOnce(stalePromise)

      // Trigger first refetch — increments fetchId
      const vm = wrapper.vm as any
      vm.fetchCve()

      // Before it resolves, trigger another refetch — increments fetchId again
      mockGET.mockResolvedValueOnce({
        data: makeCVEDetail({ cve_id: 'CVE-2024-12345', description_primary: 'Fresh data' }),
      })
      vm.fetchCve()
      await flushPromises()

      // Fresh data should be showing
      expect(wrapper.text()).toContain('Fresh data')

      // Now resolve the stale promise
      resolveStale!({
        data: makeCVEDetail({ cve_id: 'CVE-2024-12345', description_primary: 'Stale data' }),
      })
      await flushPromises()

      // Should still show fresh data, not stale
      expect(wrapper.text()).toContain('Fresh data')
      expect(wrapper.text()).not.toContain('Stale data')
    })
  })

  describe('back navigation', () => {
    it('renders a back link to search results', async () => {
      const wrapper = await mountView()
      await flushPromises()

      const backLink = wrapper.find('[data-testid="back-link"]')
      expect(backLink.exists()).toBe(true)
    })
  })

  describe('API integration', () => {
    it('fetches CVE detail with correct path params', async () => {
      await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves/{cve_id}',
        expect.objectContaining({
          params: { path: { cve_id: 'CVE-2024-12345' } },
        }),
      )
    })

    it('uses cveId from route params', async () => {
      mockRouteParams = { cveId: 'CVE-2025-99999' }
      mockCveResponse(makeCVEDetail({ cve_id: 'CVE-2025-99999' }))

      const wrapper = await mountView()
      await flushPromises()

      expect(mockGET).toHaveBeenCalledWith(
        '/cves/{cve_id}',
        expect.objectContaining({
          params: { path: { cve_id: 'CVE-2025-99999' } },
        }),
      )
      expect(wrapper.text()).toContain('CVE-2025-99999')
    })
  })
})
