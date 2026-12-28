// ABOUTME: Loads data of the active organization and classifies the outcome for PageState.
// ABOUTME: Follows org switches, and drops a response that a later load has overtaken.

import { onScopeDispose, ref, shallowRef, watch, type Ref, type ShallowRef } from 'vue'
import { useAuthStore } from '@/stores/auth'
import { useOrgRole, type OrgRole } from '@/composables/useOrgRole'
import {
  PROBLEM_ORG_SUSPENDED,
  PROBLEM_TIER_LIMIT,
  problemMessage,
  problemType,
} from '@/lib/api/problems'

export type ResourceStatus =
  | 'loading'
  | 'ready'
  | 'notFound'
  | 'suspended'
  | 'upgrade'
  | 'forbidden'
  | 'error'

/** What a call of the API client resolves to. */
export interface ApiResult<T> {
  data?: T
  error?: unknown
  response: Response
}

export interface OrgResource<T> {
  /** A page may write what a save returned. A load that started before that does not replace it. */
  data: ShallowRef<T | null>
  status: Ref<ResourceStatus>
  /** The text for every status except loading and ready. */
  message: Ref<string>
  /** True when the last refresh failed: data is the result of an earlier one. */
  stale: Ref<boolean>
  /** Clears the data and loads it again. For a changed filter, page or route parameter. */
  reload: () => Promise<void>
  /** Loads again with the data still on screen. For polling, and after a mutation. */
  refresh: () => Promise<void>
}

interface Failure {
  status: Exclude<ResourceStatus, 'loading' | 'ready'>
  message: string
}

const SUSPENDED = 'This organization is suspended.'

/** Says what a page shows for a refused or failed load. */
export function classifyFailure(result: ApiResult<unknown>, fallback: string): Failure {
  const { error, response } = result
  if (response.status === 404) {
    return {
      status: 'notFound',
      message: 'It may have been deleted, or it belongs to another organization.',
    }
  }
  if (response.status === 403) {
    const type = problemType(error)
    if (type === PROBLEM_ORG_SUSPENDED) {
      return { status: 'suspended', message: problemMessage(error, SUSPENDED) }
    }
    if (type === PROBLEM_TIER_LIMIT) {
      return {
        status: 'upgrade',
        message: problemMessage(error, "Your organization's tier does not include this."),
      }
    }
    return { status: 'forbidden', message: problemMessage(error, 'Your role does not allow it.') }
  }
  // The detail of a 500 is always "internal error", which says less than the fallback.
  return {
    status: 'error',
    message: response.status === 500 ? fallback : problemMessage(error, fallback),
  }
}

/**
 * Loads once on creation and again when the active org changes. With `onOrgChange`, an org
 * change calls it instead of loading: a paged list resets its cursor there and calls `reload`,
 * a detail page goes to its list. A role below `minRole` is `forbidden`, and nothing is sent.
 *
 * A `load` that returns null has nothing to ask for, as on the page of a new record: the status
 * is `suspended` or `ready`, with null data.
 */
export function useOrgResource<T>(
  load: (orgId: string, signal: AbortSignal) => Promise<ApiResult<T>> | null,
  options: { fallback: string; minRole?: OrgRole; onOrgChange?: () => void },
): OrgResource<T> {
  const { fallback, minRole, onOrgChange } = options
  const auth = useAuthStore()
  const { atLeast } = useOrgRole()

  const data: ShallowRef<T | null> = shallowRef(null)
  const status = ref<ResourceStatus>('loading')
  const message = ref('')
  const stale = ref(false)

  // The load whose result may still be written. Each load replaces and aborts the one before.
  let current: AbortController | null = null
  let disposed = false

  function show(shown: ResourceStatus, text = '', result: T | null = null) {
    status.value = shown
    message.value = text
    data.value = result
    stale.value = false
  }

  function abort() {
    current?.abort()
    current = null
  }

  async function run(keepData: boolean): Promise<void> {
    abort()
    const orgId = auth.activeOrgId
    if (disposed || !orgId) return
    if (minRole && !atLeast(minRole)) {
      show('forbidden', `This page needs the ${minRole} role or higher.`)
      return
    }

    const controller = new AbortController()
    current = controller
    if (!keepData) show('loading')
    const before = data.value
    // The answer may be older than what a save has written since, so it is asked for once more.
    const overtaken = () => data.value !== before

    let failure: Failure
    try {
      const request = load(orgId, controller.signal)
      if (request === null) {
        if (auth.activeOrg?.suspended) show('suspended', SUSPENDED)
        else show('ready')
        return
      }
      const result = await request
      if (current !== controller) return
      if (overtaken()) return refresh()
      if (result.response.ok) {
        show('ready', '', result.data as T)
        return
      }
      failure = classifyFailure(result, fallback)
    } catch {
      if (current !== controller) return
      if (overtaken()) return refresh()
      failure = { status: 'error', message: fallback }
    }

    const invalidatesData = ['notFound', 'suspended', 'forbidden'].includes(failure.status)
    if (keepData && !invalidatesData) {
      stale.value = true
    } else {
      show(failure.status, failure.message)
    }
  }

  const reload = () => run(false)
  const refresh = () => run(status.value === 'ready')

  watch(
    () => auth.activeOrgId,
    (orgId) => {
      abort()
      show('loading')
      // Sign-out clears the active org before the page is left.
      if (!orgId) return
      if (onOrgChange) onOrgChange()
      else void reload()
    },
  )

  onScopeDispose(() => {
    disposed = true
    abort()
  })

  void reload()

  return { data, status, message, stale, reload, refresh }
}
