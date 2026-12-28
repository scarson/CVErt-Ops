// ABOUTME: Tests the CVE detail view against a real router, for navigation from one CVE to another.
// ABOUTME: The view is reused across the parameter change, so it must fetch and show the new CVE.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, RouterView } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import { makeCVEItem } from '@/__tests__/fixtures'
import { routes } from '@/router'
import CveDetailView from '@/views/CveDetailView.vue'

type CVEDetail = components['schemas']['CVEDetail']
type Init = { params: { path: { cve_id: string } } }

const mockGET = vi.fn<(path: string, init: Init) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (path: string, init: Init) => mockGET(path, init),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

function detail(cveID: string): CVEDetail {
  return {
    ...makeCVEItem({ cve_id: cveID, description_primary: `Description of ${cveID}` }),
    affected_cpe_matches: [],
    cna_affected: [],
    affected_cpes: [],
    affected_packages: [],
    references: [],
  }
}

describe('CveDetailView with a router', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mockGET.mockReset()
    mockGET.mockImplementation((path, init) =>
      Promise.resolve(
        path === '/cves/{cve_id}'
          ? { data: detail(init.params.path.cve_id), error: undefined }
          : { data: undefined, error: { status: 404 } },
      ),
    )
  })

  it('fetches and shows the new CVE when the route changes to another CVE', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/cves/CVE-2024-0001')
    await router.isReady()
    const wrapper = mount(RouterView, { global: { plugins: [router] } })
    await flushPromises()
    // vm.$ is the component instance; vm itself is a new proxy on each findComponent.
    const first = wrapper.findComponent(CveDetailView).vm.$
    expect(wrapper.find('h1').text()).toBe('CVE-2024-0001')

    mockGET.mockClear()
    await router.push('/cves/CVE-2024-0002')
    await flushPromises()

    expect(wrapper.find('h1').text()).toBe('CVE-2024-0002')
    expect(wrapper.text()).toContain('Description of CVE-2024-0002')
    expect(wrapper.text()).not.toContain('Description of CVE-2024-0001')
    expect(mockGET.mock.calls.map(([path, init]) => [path, init.params.path.cve_id]).sort()).toEqual(
      [
        ['/cves/{cve_id}', 'CVE-2024-0002'],
        ['/cves/{cve_id}/fix-status', 'CVE-2024-0002'],
        ['/cves/{cve_id}/sources', 'CVE-2024-0002'],
      ],
    )
    // The same instance is still mounted, so the refetch came from the view's watch.
    expect(wrapper.findComponent(CveDetailView).vm.$).toBe(first)
  })
})
