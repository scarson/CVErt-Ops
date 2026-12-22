// ABOUTME: Routes and sidebar entries of the saved search pages.
// ABOUTME: Read by the router and the sidebar through the list of areas.

import { Bookmark } from 'lucide-vue-next'
import type { OrgArea } from './types'

const meta = { layout: 'authenticated', requiresAuth: true, requiresOrg: true }

export const savedSearchesArea: OrgArea = {
  routes: [
    {
      path: '/saved-searches',
      name: 'saved-searches',
      component: () => import('@/views/savedSearches/SavedSearchListView.vue'),
      props: (route) => ({ visibility: route.query.visibility }),
      meta: { ...meta, title: 'Saved Searches' },
    },
    {
      path: '/saved-searches/new',
      name: 'saved-search-new',
      component: () => import('@/views/savedSearches/SavedSearchEditView.vue'),
      meta: { ...meta, title: 'New Saved Search' },
    },
    {
      path: '/saved-searches/:id',
      name: 'saved-search-detail',
      component: () => import('@/views/savedSearches/SavedSearchDetailView.vue'),
      props: true,
      meta: { ...meta, title: 'Saved Search' },
    },
    {
      path: '/saved-searches/:id/edit',
      name: 'saved-search-edit',
      component: () => import('@/views/savedSearches/SavedSearchEditView.vue'),
      props: true,
      meta: { ...meta, title: 'Edit Saved Search' },
    },
  ],
  main: [{ label: 'Saved Searches', to: '/saved-searches', icon: Bookmark }],
  settings: [],
}
