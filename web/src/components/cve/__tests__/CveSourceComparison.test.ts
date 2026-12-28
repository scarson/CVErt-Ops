// ABOUTME: Tests for the CveSourceComparison tabbed component.
// ABOUTME: Covers tab rendering, source data display, loading, and empty states.

import { describe, it, expect, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import type { components } from '@/lib/api/schema'
import CveSourceComparison from '@/components/cve/CveSourceComparison.vue'

type CVESourceResponse = components['schemas']['CVESourceResponse']

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ query: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

function makeSource(overrides: Partial<CVESourceResponse> = {}): CVESourceResponse {
  return {
    source_name: 'nvd',
    ingested_at: '2024-12-15T10:30:00Z',
    source_date_modified: '2024-12-14T08:00:00Z',
    source_id: 'CVE-2024-12345',
    source_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345',
    normalized_json: {
      description: 'Test description from NVD',
      cvss_v3_score: 9.8,
      severity: 'critical',
    },
    ...overrides,
  }
}

async function mountComponent(props: Record<string, unknown> = {}) {
  return mount(CveSourceComparison, { props: props as any })
}

describe('CveSourceComparison', () => {
  describe('several advisories from one source', () => {
    it('shows a selectable tab with the advisory ID for each', async () => {
      const sources = [
        makeSource({ source_name: 'osv', source_id: 'GHSA-a', normalized_json: { marker: 'first-record' } }),
        makeSource({ source_name: 'osv', source_id: 'PYSEC-b', normalized_json: { marker: 'second-record' } }),
      ]
      const wrapper = await mountComponent({ sources, loading: false })

      const tabs = wrapper.findAll('[role="tab"]')
      expect(tabs.map((t) => t.text())).toEqual(['OSV GHSA-a', 'OSV PYSEC-b'])
      expect(wrapper.text()).toContain('first-record')

      await tabs[1]!.trigger('mousedown', { button: 0 })
      expect(wrapper.text()).toContain('second-record')
      expect(wrapper.text()).not.toContain('first-record')
    })

    it('shows only the source name when a source has one row', async () => {
      const wrapper = await mountComponent({
        sources: [makeSource({ source_name: 'nvd' }), makeSource({ source_name: 'osv', source_id: 'GHSA-a' })],
        loading: false,
      })
      expect(wrapper.findAll('[role="tab"]').map((t) => t.text())).toEqual(['NVD', 'OSV'])
    })
  })

  describe('rendering', () => {
    it('renders a tab for each source', async () => {
      const sources = [
        makeSource({ source_name: 'nvd' }),
        makeSource({ source_name: 'mitre' }),
        makeSource({ source_name: 'ghsa' }),
      ]
      const wrapper = await mountComponent({ sources, loading: false })

      expect(wrapper.text()).toContain('NVD')
      expect(wrapper.text()).toContain('MITRE')
      expect(wrapper.text()).toContain('GHSA')
    })

    it('shows source metadata for the active tab', async () => {
      const sources = [
        makeSource({
          source_name: 'nvd',
          source_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345',
          ingested_at: '2024-12-15T10:30:00Z',
        }),
      ]
      const wrapper = await mountComponent({ sources, loading: false })

      expect(wrapper.text()).toContain('nvd.nist.gov')
    })

    it('renders normalized_json content', async () => {
      const sources = [
        makeSource({
          source_name: 'nvd',
          normalized_json: {
            description: 'A test vulnerability description',
            cvss_v3_score: 7.5,
          },
        }),
      ]
      const wrapper = await mountComponent({ sources, loading: false })

      expect(wrapper.text()).toContain('description')
      expect(wrapper.text()).toContain('A test vulnerability description')
    })
  })

  describe('source name formatting', () => {
    it('uppercases known source names', async () => {
      const sources = [makeSource({ source_name: 'nvd' })]
      const wrapper = await mountComponent({ sources, loading: false })

      expect(wrapper.text()).toContain('NVD')
    })

    it('capitalizes unknown source names', async () => {
      const sources = [makeSource({ source_name: 'custom-feed' })]
      const wrapper = await mountComponent({ sources, loading: false })

      expect(wrapper.text()).toContain('Custom-feed')
    })
  })

  describe('states', () => {
    it('shows loading state', async () => {
      const wrapper = await mountComponent({ sources: [], loading: true })

      expect(wrapper.text()).toContain('Loading')
    })

    it('shows empty state when no sources', async () => {
      const wrapper = await mountComponent({ sources: [], loading: false })

      expect(wrapper.text()).toContain('No source data available')
    })

    it('says that the sources could not be loaded, not that there are none', async () => {
      const wrapper = await mountComponent({ sources: [], loading: false, failed: true })

      expect(wrapper.text()).toBe('Source data could not be loaded.')
    })
  })
})
