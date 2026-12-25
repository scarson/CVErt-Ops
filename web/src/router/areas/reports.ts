// ABOUTME: Routes and sidebar entries of the report pages.
// ABOUTME: Read by the router and the sidebar through the list of areas.

import { CalendarClock } from 'lucide-vue-next'
import type { OrgArea } from './types'

export const reportsArea: OrgArea = {
  routes: [
    {
      path: '/reports',
      name: 'reports',
      component: () => import('@/views/reports/ReportListView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Reports' },
    },
    {
      path: '/reports/:id',
      name: 'report-detail',
      component: () => import('@/views/reports/ReportDetailView.vue'),
      props: true,
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Report' },
    },
  ],
  main: [{ label: 'Reports', to: '/reports', icon: CalendarClock }],
  settings: [],
}
