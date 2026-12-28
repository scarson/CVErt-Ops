// ABOUTME: Tests the invitation view against a real router, for navigation from one invitation to another.
// ABOUTME: The view is reused across the parameter change, so it must load and show the new invitation.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, RouterView } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { routes } from '@/router'
import InvitationView from '@/views/InvitationView.vue'

type Init = { params: { path: { token: string } } }

const mockGET = vi.fn<(path: string, init: Init) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (path: string, init: Init) => mockGET(path, init),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

describe('InvitationView with a router', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mockGET.mockReset()
    mockGET.mockImplementation((_path, init) =>
      Promise.resolve({
        data: {
          org_name: `Org ${init.params.path.token}`,
          role: 'member',
          expires_at: '2026-12-31T00:00:00Z',
        },
        error: undefined,
      }),
    )
  })

  it('loads and shows the new invitation when the route changes to another token', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/invitations/token-a')
    await router.isReady()
    const wrapper = mount(RouterView, { global: { plugins: [router] } })
    await flushPromises()
    // vm.$ is the component instance; vm itself is a new proxy on each findComponent.
    const first = wrapper.findComponent(InvitationView).vm.$
    expect(wrapper.text()).toContain('Org token-a')

    mockGET.mockClear()
    await router.push('/invitations/token-b')
    await flushPromises()

    expect(wrapper.text()).toContain('Org token-b')
    expect(wrapper.text()).not.toContain('Org token-a')
    expect(mockGET.mock.calls).toEqual([
      ['/auth/invitations/{token}', { params: { path: { token: 'token-b' } } }],
    ])
    // The same instance is still mounted, so the reload came from the view's watch.
    expect(wrapper.findComponent(InvitationView).vm.$).toBe(first)
  })
})
