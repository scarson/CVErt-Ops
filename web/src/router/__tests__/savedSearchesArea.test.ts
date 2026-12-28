// ABOUTME: Tests for the routes and the sidebar entry of the saved search pages.
// ABOUTME: Checks the paths, titles and guards, and that every role sees the entry.

import { describe, it, expect, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

vi.mock('@/lib/api/client', () => ({ default: {} }))

import { routes } from '../index'
import { savedSearchesArea } from '../areas/savedSearches'
import SavedSearchDetailView from '@/views/savedSearches/SavedSearchDetailView.vue'
import SavedSearchEditView from '@/views/savedSearches/SavedSearchEditView.vue'
import SavedSearchListView from '@/views/savedSearches/SavedSearchListView.vue'

describe('saved searches area', () => {
  it.each([
    ['/saved-searches', 'saved-searches', 'Saved Searches', SavedSearchListView],
    ['/saved-searches/new', 'saved-search-new', 'New Saved Search', SavedSearchEditView],
    ['/saved-searches/search-001', 'saved-search-detail', 'Saved Search', SavedSearchDetailView],
    ['/saved-searches/search-001/edit', 'saved-search-edit', 'Edit Saved Search', SavedSearchEditView],
  ])('serves %s to signed-in members of an organization', async (path, name, title, view) => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    const route = router.resolve(path)

    expect(route.name).toBe(name)
    expect(route.meta).toEqual({ layout: 'authenticated', requiresAuth: true, requiresOrg: true, title })
    const load = route.matched[0]!.components!.default as () => Promise<{ default: unknown }>
    expect((await load()).default).toBe(view)
  })

  it('lists the page in the main part of the sidebar, for every role', () => {
    expect(savedSearchesArea.settings).toEqual([])
    expect(savedSearchesArea.main.map(({ label, to, minRole }) => ({ label, to, minRole }))).toEqual([
      { label: 'Saved Searches', to: '/saved-searches', minRole: undefined },
    ])
  })
})
