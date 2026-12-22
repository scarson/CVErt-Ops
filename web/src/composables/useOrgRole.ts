// ABOUTME: The caller's role in the active organization.
// ABOUTME: Lets a page show only the controls the server would accept from the caller.

import { computed } from 'vue'
import { useAuthStore } from '@/stores/auth'
import { hasRole, type OrgRole } from '@/lib/roles'

export type { OrgRole }

export function useOrgRole() {
  const auth = useAuthStore()
  const role = computed<string | undefined>(() => auth.activeOrg?.role)
  const atLeast = (min: OrgRole) => hasRole(role.value, min)
  return { role, atLeast }
}
