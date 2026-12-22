// ABOUTME: Tests for the routes and the sidebar entry of the report pages.
// ABOUTME: Checks the paths, titles and guards, and that every role sees the entry.

import { describe, it, expect, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

vi.mock('@/lib/api/client', () => ({ default: {} }))

import { routes } from '../index'
import { reportsArea } from '../areas/reports'
import ReportDetailView from '@/views/reports/ReportDetailView.vue'
import ReportListView from '@/views/reports/ReportListView.vue'

describe('reports area', () => {
  it.each([
    ['/reports', 'reports', 'Reports', ReportListView],
    ['/reports/r-1', 'report-detail', 'Report', ReportDetailView],
  ])('serves %s to signed-in members of an organization', async (path, name, title, view) => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    const route = router.resolve(path)

    expect(route.name).toBe(name)
    expect(route.meta).toEqual({ layout: 'authenticated', requiresAuth: true, requiresOrg: true, title })
    const load = route.matched[0]!.components!.default as () => Promise<{ default: unknown }>
    expect((await load()).default).toBe(view)
  })

  it('lists the reports under Main for every role', () => {
    expect(reportsArea.settings).toEqual([])
    expect(reportsArea.main.map(({ label, to, minRole }) => ({ label, to, minRole }))).toEqual([
      { label: 'Reports', to: '/reports', minRole: undefined },
    ])
  })
})
