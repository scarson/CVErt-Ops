// ABOUTME: Tests for the CVE results table component.
// ABOUTME: Covers column rendering, score badges, the KEV and ransomware markers, description truncation, and empty/loading states.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import CveResultsTable from '@/components/cve/CveResultsTable.vue'
import { makeCVEItem } from '@/__tests__/fixtures'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ query: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

function makeCVE(overrides: Parameters<typeof makeCVEItem>[0] = {}) {
  return makeCVEItem({
    description_primary:
      'A critical vulnerability in Apache Log4j allows remote code execution via crafted log messages.',
    ...overrides,
  })
}

async function mountTable(props = {}) {
  return mount(CveResultsTable, {
    props: {
      items: [],
      loading: false,
      ...props,
    },
  })
}

describe('CveResultsTable', () => {
  describe('rendering', () => {
    it('renders table headers', async () => {
      const wrapper = await mountTable()

      const text = wrapper.text()
      expect(text).toContain('CVE ID')
      expect(text).toContain('Description')
      expect(text).toContain('CVSS')
      expect(text).toContain('EPSS')
      expect(text).toContain('Modified')
    })

    it('renders CVE rows with data', async () => {
      const items = [makeCVE()]
      const wrapper = await mountTable({ items })

      const text = wrapper.text()
      expect(text).toContain('CVE-2024-12345')
      expect(text).toContain('9.8')
    })

    it('renders CVE ID as a link to detail page', async () => {
      const items = [makeCVE()]
      const wrapper = await mountTable({ items })

      const link = wrapper.find('a[href="/cves/CVE-2024-12345"]')
      expect(link.exists()).toBe(true)
    })

    it('truncates long descriptions', async () => {
      const longDesc = 'A'.repeat(200)
      const items = [makeCVE({ description_primary: longDesc })]
      const wrapper = await mountTable({ items })

      // The description column shows the first 120 characters and an ellipsis.
      const descCell = wrapper.find('tbody tr').findAll('td')[1]!
      expect(descCell.text()).toBe('A'.repeat(120) + '...')
      expect(descCell.attributes('title')).toBe(longDesc)
      // No other cell shows the full text either.
      expect(wrapper.text()).not.toContain(longDesc)
    })

    it('renders multiple rows', async () => {
      const items = [
        makeCVE({ cve_id: 'CVE-2024-0001' }),
        makeCVE({ cve_id: 'CVE-2024-0002' }),
        makeCVE({ cve_id: 'CVE-2024-0003' }),
      ]
      const wrapper = await mountTable({ items })

      expect(wrapper.text()).toContain('CVE-2024-0001')
      expect(wrapper.text()).toContain('CVE-2024-0002')
      expect(wrapper.text()).toContain('CVE-2024-0003')
    })
  })

  describe('severity badges', () => {
    it('renders a badge for critical severity', async () => {
      const items = [makeCVE({ severity: 'critical', cvss_v3_score: 9.8 })]
      const wrapper = await mountTable({ items })

      const badge = wrapper.find('[data-testid="cvss-badge"]')
      expect(badge.exists()).toBe(true)
      expect(badge.text()).toContain('9.8')
    })

    it('shows N/A when no CVSS score is available', async () => {
      const items = [makeCVE({ cvss_v3_score: undefined, severity: undefined })]
      const wrapper = await mountTable({ items })

      const badge = wrapper.find('[data-testid="cvss-badge"]')
      expect(badge.text()).toContain('N/A')
    })
  })

  describe('KEV marker', () => {
    it('marks only the rows in the CISA KEV catalog', async () => {
      const items = [
        makeCVE({ cve_id: 'CVE-2024-0001', in_cisa_kev: true, kev_ransomware_use: true }),
        makeCVE({ cve_id: 'CVE-2024-0002', in_cisa_kev: true, kev_ransomware_use: false }),
        makeCVE({ cve_id: 'CVE-2024-0003' }),
      ]
      const wrapper = await mountTable({ items })

      expect(wrapper.findAll('[data-testid="kev-marker"]')).toHaveLength(2)

      const rows = wrapper.findAll('tbody tr')
      expect(rows[0]!.find('[data-testid="kev-marker"]').exists()).toBe(true)
      expect(rows[0]!.find('[data-testid="ransomware-marker"]').exists()).toBe(true)
      expect(rows[1]!.find('[data-testid="kev-marker"]').exists()).toBe(true)
      expect(rows[1]!.find('[data-testid="ransomware-marker"]').exists()).toBe(false)
      expect(rows[2]!.find('[data-testid="kev-marker"]').exists()).toBe(false)
      expect(rows[2]!.find('[data-testid="ransomware-marker"]').exists()).toBe(false)
    })

    it('shows a KEV label with a descriptive title', async () => {
      const items = [makeCVE({ in_cisa_kev: true })]
      const wrapper = await mountTable({ items })

      const marker = wrapper.find('[data-testid="kev-marker"]')
      expect(marker.attributes('title')).toBe(
        'In CISA Known Exploited Vulnerabilities catalog',
      )
      expect(marker.text()).toBe('KEV')
    })
  })

  describe('ransomware marker', () => {
    it('marks only the rows with known ransomware campaign use', async () => {
      const items = [
        makeCVE({ cve_id: 'CVE-2024-0001', in_cisa_kev: true, kev_ransomware_use: true }),
        makeCVE({ cve_id: 'CVE-2024-0002', in_cisa_kev: true, kev_ransomware_use: false }),
        makeCVE({ cve_id: 'CVE-2024-0003' }),
      ]
      const wrapper = await mountTable({ items })

      const markers = wrapper.findAll('[data-testid="ransomware-marker"]')
      expect(markers).toHaveLength(1)

      const rows = wrapper.findAll('tbody tr')
      expect(rows[0]!.find('[data-testid="ransomware-marker"]').exists()).toBe(true)
      expect(rows[1]!.find('[data-testid="ransomware-marker"]').exists()).toBe(false)
      expect(rows[2]!.find('[data-testid="ransomware-marker"]').exists()).toBe(false)
    })

    it('shows a Ransomware label with a descriptive title', async () => {
      const items = [makeCVE({ in_cisa_kev: true, kev_ransomware_use: true })]
      const wrapper = await mountTable({ items })

      const marker = wrapper.find('[data-testid="ransomware-marker"]')
      expect(marker.attributes('title')).toBe('Known ransomware campaign use')
      expect(marker.text()).toBe('Ransomware')
    })
  })

  describe('EPSS score', () => {
    it('formats EPSS as percentage', async () => {
      const items = [makeCVE({ epss_score: 0.975 })]
      const wrapper = await mountTable({ items })

      expect(wrapper.text()).toContain('97.5%')
    })

    it('shows dash when no EPSS score', async () => {
      const items = [makeCVE({ epss_score: undefined })]
      const wrapper = await mountTable({ items })

      const cells = wrapper.findAll('td')
      const epssCell = cells.find((c) => c.text() === '\u2014')
      expect(epssCell).toBeDefined()
    })
  })

  describe('states', () => {
    it('shows empty state when no items and not loading', async () => {
      const wrapper = await mountTable({ items: [], loading: false })

      expect(wrapper.text()).toContain('No CVEs found matching your search')
    })

    it('shows loading state', async () => {
      const wrapper = await mountTable({ items: [], loading: true })

      expect(wrapper.text()).toContain('Loading')
    })

    it('does not show empty state when loading', async () => {
      const wrapper = await mountTable({ items: [], loading: true })

      expect(wrapper.text()).not.toContain('No CVEs found matching your search')
    })

    it('has aria-live region for loading state announcements', async () => {
      const wrapper = await mountTable({ items: [], loading: true })

      const liveRegion = wrapper.find('[aria-live]')
      expect(liveRegion.exists()).toBe(true)
      expect(liveRegion.attributes('aria-live')).toBe('polite')
    })
  })

  describe('date formatting', () => {
    const originalTZ = process.env.TZ

    afterEach(() => {
      if (originalTZ === undefined) delete process.env.TZ
      else process.env.TZ = originalTZ
    })

    it('formats the modified date', async () => {
      process.env.TZ = 'UTC'
      const items = [makeCVE({ date_modified: '2024-12-15T10:30:00Z' })]
      const wrapper = await mountTable({ items })

      expect(wrapper.find('tbody tr').findAll('td')[4]!.text()).toBe('Dec 15, 2024')
    })
  })
})
