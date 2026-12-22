// ABOUTME: Tests for the organization role helpers.
// ABOUTME: Covers role ordering, unknown roles, and the roles a caller may give another user.

import { describe, it, expect } from 'vitest'
import { hasRole, rolesAssignableBy } from '@/lib/roles'

describe('hasRole', () => {
  it.each([
    ['owner', 'admin', true],
    ['admin', 'admin', true],
    ['member', 'admin', false],
    ['member', 'member', true],
    ['viewer', 'member', false],
  ] as const)('%s has at least %s: %s', (role, minimum, expected) => {
    expect(hasRole(role, minimum)).toBe(expected)
  })

  it.each([undefined, '', 'superuser', 'toString'])('gives %s no role', (role) => {
    expect(hasRole(role, 'viewer')).toBe(false)
  })
})

describe('rolesAssignableBy', () => {
  it('offers roles up to the caller’s own, and never owner', () => {
    expect(rolesAssignableBy('owner')).toEqual(['admin', 'member', 'viewer'])
    expect(rolesAssignableBy('admin')).toEqual(['admin', 'member', 'viewer'])
    expect(rolesAssignableBy('member')).toEqual(['member', 'viewer'])
  })
})
