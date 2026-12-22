// ABOUTME: Tests that a tab notices when another tab of the browser changes who is signed in.
// ABOUTME: Each tab is a store of its own over one local storage, with the storage events a browser sends between tabs.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createPinia, type Pinia } from 'pinia'
import { json, problemResponse, resetApiServer, respondTo } from '@/__tests__/apiServer'
import { makeOrg, makeUser } from '@/__tests__/fixtures'
import { onSignedInUserChangedElsewhere, useAuthStore } from '@/stores/auth'

const alice = makeUser({ user_id: 'alice', orgs: [makeOrg({ org_id: 'org-a' })] })
const bob = makeUser({ user_id: 'bob', orgs: [makeOrg({ org_id: 'org-b' })] })

describe('sign-in changes in another tab', () => {
  let thisTab: Pinia
  let otherTab: Pinia
  const changed = vi.fn<() => void>()
  let stop: () => void

  function serverSessionOf(user: typeof alice | null) {
    respondTo('GET /auth/me', () => (user ? json(user) : problemResponse(401)))
  }

  // Runs an action in the other tab, then sends this tab the storage events a
  // browser sends for it: one for each key whose value differs.
  async function inOtherTab(action: () => Promise<unknown>) {
    const before = { ...localStorage } as Record<string, string>
    await action()
    const after = { ...localStorage } as Record<string, string>
    for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
      if (before[key] === after[key]) continue
      window.dispatchEvent(
        new StorageEvent('storage', { key, oldValue: before[key] ?? null, newValue: after[key] ?? null }),
      )
    }
  }

  beforeEach(() => {
    localStorage.clear()
    resetApiServer()
    changed.mockReset()
    respondTo('POST /auth/refresh', () => problemResponse(401))
    respondTo('POST /auth/logout', () => json({}))
    respondTo('POST /auth/login', () => json({}))
    thisTab = createPinia()
    otherTab = createPinia()
    stop = onSignedInUserChangedElsewhere(changed, thisTab)
  })

  afterEach(() => stop())

  it('reports a sign-out', async () => {
    serverSessionOf(alice)
    await useAuthStore(thisTab).fetchMe()
    await useAuthStore(otherTab).fetchMe()

    await inOtherTab(() => useAuthStore(otherTab).logout())

    expect(changed).toHaveBeenCalledTimes(1)
  })

  it('reports a sign-in as someone else over an expired session', async () => {
    serverSessionOf(alice)
    await useAuthStore(thisTab).fetchMe()

    serverSessionOf(bob)
    await inOtherTab(() => useAuthStore(otherTab).login('bob@example.com', 'pw'))

    expect(changed).toHaveBeenCalledTimes(1)
  })

  it('stays quiet when the other tab loads the same user or selects an org', async () => {
    serverSessionOf(alice)
    await useAuthStore(thisTab).fetchMe()

    await inOtherTab(() => useAuthStore(otherTab).fetchMe())
    await inOtherTab(async () => useAuthStore(otherTab).setActiveOrg('org-z'))

    expect(changed).not.toHaveBeenCalled()
  })

  it('stays quiet while nobody is signed in here, so a half-typed sign-in is kept', async () => {
    serverSessionOf(bob)
    await inOtherTab(() => useAuthStore(otherTab).login('bob@example.com', 'pw'))

    expect(changed).not.toHaveBeenCalled()
  })
})
