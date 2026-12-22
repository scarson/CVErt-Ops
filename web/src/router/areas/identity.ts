// ABOUTME: Routes and sidebar entries of the single sign-on and SCIM pages.
// ABOUTME: Read by the router and the sidebar through the list of areas.

import { KeyRound, UserRoundCog } from 'lucide-vue-next'
import type { OrgArea } from './types'

export const identityArea: OrgArea = {
  routes: [
    {
      path: '/settings/sso',
      name: 'sso-settings',
      component: () => import('@/views/identity/SSOSettingsView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Single Sign-On' },
    },
    {
      path: '/settings/scim',
      name: 'scim-settings',
      component: () => import('@/views/identity/SCIMSettingsView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'SCIM Provisioning' },
    },
  ],
  main: [],
  settings: [
    { label: 'Single Sign-On', to: '/settings/sso', icon: KeyRound, minRole: 'owner' },
    { label: 'SCIM Provisioning', to: '/settings/scim', icon: UserRoundCog, minRole: 'admin' },
  ],
}
