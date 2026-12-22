// ABOUTME: Organization roles in order of rank, for showing the controls a member may use.
// ABOUTME: Only a display aid: the server decides whether a request is allowed.

export type OrgRole = 'owner' | 'admin' | 'member' | 'viewer'

const RANKED_ROLES: readonly string[] = ['viewer', 'member', 'admin', 'owner'] satisfies OrgRole[]

const ASSIGNABLE_ROLES = ['admin', 'member', 'viewer'] as const satisfies OrgRole[]

/** Reports whether the role is the minimum or higher. An unknown role never is. */
export function hasRole(role: string | undefined, minimum: OrgRole): boolean {
  return role !== undefined && RANKED_ROLES.indexOf(role) >= RANKED_ROLES.indexOf(minimum)
}

/** The roles a caller may give another user: up to their own, and never owner. */
export function rolesAssignableBy(callerRole: string): string[] {
  return ASSIGNABLE_ROLES.filter((role) => hasRole(callerRole, role))
}
