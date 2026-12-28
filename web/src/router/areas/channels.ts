// ABOUTME: Routes and sidebar entries of the notification channel and delivery pages.
// ABOUTME: Read by the router and the sidebar through the list of areas.

import { BellRing, Send } from 'lucide-vue-next'
import type { OrgArea } from './types'

export const channelsArea: OrgArea = {
  routes: [
    {
      path: '/settings/channels',
      name: 'channels',
      component: () => import('@/views/channels/ChannelListView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Notification Channels' },
    },
    {
      path: '/settings/channels/:id',
      name: 'channel-detail',
      component: () => import('@/views/channels/ChannelDetailView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Notification Channel' },
    },
    {
      path: '/settings/deliveries',
      name: 'deliveries',
      component: () => import('@/views/channels/DeliveryLogView.vue'),
      meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Delivery Log' },
    },
  ],
  main: [],
  settings: [
    { label: 'Channels', to: '/settings/channels', icon: BellRing },
    { label: 'Delivery Log', to: '/settings/deliveries', icon: Send },
  ],
}
