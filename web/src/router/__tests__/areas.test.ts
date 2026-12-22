// ABOUTME: Tests that the router serves the routes of the organization page areas.
// ABOUTME: A route left out would show the not-found page, whose pattern matches every path.

import { describe, it, expect, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

vi.mock('@/lib/api/client', () => ({ default: {} }))

vi.mock('@/router/areas', () => {
  const area = (path: string, name: string) => ({
    routes: [{ path, name, component: { render: () => null } }],
    main: [],
    settings: [],
  })
  return { orgAreas: [area('/alert-rules', 'alert-rules'), area('/settings/sso', 'sso-settings')] }
})

import { routes } from '../index'

describe('area routes', () => {
  it.each([
    ['/alert-rules', 'alert-rules'],
    ['/settings/sso', 'sso-settings'],
    ['/settings/other', 'not-found'],
  ])('%s resolves to %s', (path, name) => {
    const router = createRouter({ history: createMemoryHistory(), routes })

    expect(router.resolve(path).name).toBe(name)
  })
})
