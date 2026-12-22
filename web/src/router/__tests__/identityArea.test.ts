// ABOUTME: Tests for the routes and sidebar entries of the single sign-on and SCIM pages.
// ABOUTME: Checks the paths, titles and guards, and which roles see the entries.

import { describe, it, expect, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

vi.mock('@/lib/api/client', () => ({ default: {} }))

import { routes } from '../index'
import { identityArea } from '../areas/identity'
import SCIMSettingsView from '@/views/identity/SCIMSettingsView.vue'
import SSOSettingsView from '@/views/identity/SSOSettingsView.vue'

describe('identity area', () => {
  it.each([
    ['/settings/sso', 'sso-settings', 'Single Sign-On', SSOSettingsView],
    ['/settings/scim', 'scim-settings', 'SCIM Provisioning', SCIMSettingsView],
  ])('serves %s to signed-in members of an organization', async (path, name, title, view) => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    const route = router.resolve(path)

    expect(route.name).toBe(name)
    expect(route.meta).toEqual({ layout: 'authenticated', requiresAuth: true, requiresOrg: true, title })
    const load = route.matched[0]!.components!.default as () => Promise<{ default: unknown }>
    expect((await load()).default).toBe(view)
  })

  it('lists the pages under Settings for the roles that may read them', () => {
    expect(identityArea.main).toEqual([])
    expect(identityArea.settings.map(({ label, to, minRole }) => ({ label, to, minRole }))).toEqual([
      { label: 'Single Sign-On', to: '/settings/sso', minRole: 'owner' },
      { label: 'SCIM Provisioning', to: '/settings/scim', minRole: 'admin' },
    ])
  })
})
