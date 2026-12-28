// ABOUTME: Routes and sidebar entries of the alert rule pages.
// ABOUTME: Read by the router and the sidebar through the list of areas.

import { Bell } from 'lucide-vue-next'
import type { OrgArea } from './types'

const meta = { layout: 'authenticated', requiresAuth: true, requiresOrg: true }

export const alertRulesArea: OrgArea = {
  routes: [
    {
      path: '/alert-rules',
      name: 'alert-rules',
      component: () => import('@/views/alertRules/AlertRuleListView.vue'),
      props: (route) => ({ status: route.query.status }),
      meta: { ...meta, title: 'Alert Rules' },
    },
    {
      path: '/alert-rules/new',
      name: 'alert-rule-new',
      component: () => import('@/views/alertRules/AlertRuleEditView.vue'),
      meta: { ...meta, title: 'New Alert Rule' },
    },
    {
      path: '/alert-rules/:id',
      name: 'alert-rule-detail',
      component: () => import('@/views/alertRules/AlertRuleDetailView.vue'),
      props: true,
      meta: { ...meta, title: 'Alert Rule' },
    },
    {
      path: '/alert-rules/:id/edit',
      name: 'alert-rule-edit',
      component: () => import('@/views/alertRules/AlertRuleEditView.vue'),
      props: true,
      meta: { ...meta, title: 'Edit Alert Rule' },
    },
  ],
  main: [{ label: 'Alert Rules', to: '/alert-rules', icon: Bell }],
  settings: [],
}
