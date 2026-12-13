// ABOUTME: Tests for the banner shown while the active organization is suspended.
// ABOUTME: Covers the suspended, active and no-org cases.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import OrgSuspendedBanner from '@/components/OrgSuspendedBanner.vue'

function seed(suspended: boolean) {
  const auth = useAuthStore()
  auth.user = {
    user_id: 'u1',
    email: 'sam@example.com',
    display_name: 'Sam Carter',
    is_site_admin: false,
    force_password_reset: false,
    has_password: true,
    orgs: [{ org_id: 'org-1', name: 'Acme Corp', role: 'owner', suspended }],
  }
  auth.setActiveOrg('org-1')
}

describe('OrgSuspendedBanner', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
  })

  it('shows when the active org is suspended', () => {
    seed(true)
    const wrapper = mount(OrgSuspendedBanner)

    const banner = wrapper.get('[role="alert"]')
    expect(banner.text()).toContain('Acme Corp is suspended')
    expect(banner.text()).toContain('Contact your site administrator')
  })

  it('is hidden when the active org is not suspended', () => {
    seed(false)
    const wrapper = mount(OrgSuspendedBanner)

    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })

  it('is hidden with no active org', () => {
    const wrapper = mount(OrgSuspendedBanner)

    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })
})
