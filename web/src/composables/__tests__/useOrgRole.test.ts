// ABOUTME: Tests for the caller's role in the active organization.
// ABOUTME: Covers every pair of roles, an unknown role, no active org, and an org switch.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { useOrgRole, type OrgRole } from '@/composables/useOrgRole'
import { makeOrg, makeUser } from '@/__tests__/fixtures'

vi.mock('@/lib/api/client', () => ({ default: {} }))

const ROLES: OrgRole[] = ['viewer', 'member', 'admin', 'owner']

function signIn(...orgs: ReturnType<typeof makeOrg>[]) {
  const auth = useAuthStore()
  auth.user = makeUser({ orgs })
  auth.setActiveOrg(orgs[0]!.org_id)
  return auth
}

describe('useOrgRole', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
  })

  it.each(ROLES.flatMap((role, rank) => ROLES.map((min, minRank) => [role, min, rank >= minRank] as const)))(
    '%s is at least %s: %s',
    (role, min, expected) => {
      signIn(makeOrg({ role }))
      expect(useOrgRole().atLeast(min)).toBe(expected)
    },
  )

  it('puts an unknown role below viewer', () => {
    signIn(makeOrg({ role: 'auditor' }))
    expect(useOrgRole().atLeast('viewer')).toBe(false)
  })

  it('has no role without an active org', () => {
    const { role, atLeast } = useOrgRole()
    expect(role.value).toBeUndefined()
    expect(atLeast('viewer')).toBe(false)
  })

  it('follows an org switch', () => {
    const auth = signIn(makeOrg({ role: 'owner' }), makeOrg({ org_id: 'org-2', role: 'viewer' }))
    const { role, atLeast } = useOrgRole()
    expect(role.value).toBe('owner')

    auth.setActiveOrg('org-2')

    expect(role.value).toBe('viewer')
    expect(atLeast('member')).toBe(false)
  })
})
