// ABOUTME: Ties a view's requests to the organization whose rows it shows.
// ABOUTME: Lets the view drop responses that arrive after an org switch or a later load.

import { ref, onMounted, watch } from 'vue'
import { useAuthStore } from '@/stores/auth'

export interface OrgRequest {
  /** The org the view shows, for the request's path. */
  orgId: string
  /** False once the result must not change the view. */
  isCurrent: () => boolean
}

/**
 * Loads a view's rows when it mounts and after each switch of the active org.
 * `reset` must drop the rows and close the dialogs about them; it runs before the load.
 */
export function useOrgRequests(view: { load: () => void; reset: () => void }) {
  const auth = useAuthStore()
  // Changes together with the reset, so rows on screen always belong to this org.
  const shownOrgId = ref(auth.activeOrgId)
  let orgSwitches = 0
  let loads = 0

  // For a request about rows on screen. It stays current until the org changes.
  function startAction(): OrgRequest {
    const startedAt = orgSwitches
    return { orgId: shownOrgId.value!, isCurrent: () => startedAt === orgSwitches }
  }

  // For a request that fills the rows. A later load also supersedes it.
  function startLoad(): OrgRequest {
    const load = ++loads
    const { orgId, isCurrent } = startAction()
    return { orgId, isCurrent: () => isCurrent() && load === loads }
  }

  onMounted(view.load)

  watch(
    () => auth.activeOrgId,
    (orgId) => {
      orgSwitches++
      shownOrgId.value = orgId
      view.reset()
      // Sign-out clears the active org before the view is left.
      if (orgId) view.load()
    },
  )

  return { shownOrgId, startAction, startLoad }
}
