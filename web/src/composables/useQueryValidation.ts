// ABOUTME: Checks a query with the server while it is edited, shortly after the last change.
// ABOUTME: Tells an invalid query, which has errors, from a check that could not be made.

import { onScopeDispose, ref, shallowRef, watch, type Ref } from 'vue'
import client from '@/lib/api/client'
import { errorsUnder, type FieldError } from '@/lib/api/problems'
import type { RuleQuery } from '@/lib/alertRules/draft'
import { useAuthStore } from '@/stores/auth'

/** A message about the condition at `index`, or about the query as a whole at -1. */
export interface QueryMessage {
  index: number
  message: string
}

const DEBOUNCE_MS = 500

/** Reads the condition's index from locations such as `conditions[2].severity`. */
export function messageAt({ location, message }: FieldError): QueryMessage {
  const index = /^conditions\[(\d+)\]/.exec(location)?.[1]
  return { index: index === undefined ? -1 : Number(index), message }
}

/**
 * Nothing is sent for null, which an unfinished query is; the messages of the last check then
 * stay. A check that fails has no messages: the query may be valid.
 */
export function useQueryValidation(query: Ref<RuleQuery | null>, watchlistIds: Ref<string[]>) {
  const auth = useAuthStore()

  const errors = shallowRef<QueryMessage[]>([])
  const warnings = shallowRef<QueryMessage[]>([])
  const state = ref<'idle' | 'checking' | 'checked' | 'failed'>('idle')
  /** The query the messages are about. */
  const checkedQuery = shallowRef<RuleQuery | null>(null)

  // The check that is waiting, under way or done, and what it is about.
  let latest: { content: string; query: RuleQuery } | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  let request: AbortController | null = null

  function cancel() {
    clearTimeout(timer)
    request?.abort()
    request = null
    latest = null
  }

  function show(outcome: 'checked' | 'failed', found: { errors: QueryMessage[]; warnings: QueryMessage[] }) {
    errors.value = found.errors
    warnings.value = found.warnings
    checkedQuery.value = latest?.query ?? null
    state.value = outcome
    // An equal query is worth another check after one that failed.
    if (outcome === 'failed') latest = null
  }

  async function send(sent: RuleQuery, ids: string[]) {
    const orgId = auth.activeOrgId
    if (!orgId) return
    const controller = new AbortController()
    request = controller
    let found: { errors: QueryMessage[]; warnings: QueryMessage[] } | null = null
    try {
      const { data, error } = await client.POST('/orgs/{org_id}/alert-rules/validate', {
        params: { path: { org_id: orgId } },
        body: { logic: sent.logic, conditions: sent.conditions, watchlist_ids: ids },
        signal: controller.signal,
      })
      if (data) {
        const strip = ({ index, message }: QueryMessage) => ({ index, message })
        found = { errors: data.errors.map(strip), warnings: data.warnings.map(strip) }
      } else {
        const located = errorsUnder(error, 'body', ['conditions', 'logic']).map(messageAt)
        if (located.length > 0) found = { errors: located, warnings: [] }
      }
    } catch {
      // A rejected request is a failed check, reported below.
    }
    if (request !== controller) return
    show(found ? 'checked' : 'failed', found ?? { errors: [], warnings: [] })
  }

  watch(
    [query, watchlistIds],
    ([current, ids]) => {
      if (current === null) {
        cancel()
        state.value = 'idle'
        return
      }
      const content = JSON.stringify([current, ids])
      if (latest?.content === content) {
        latest.query = current
        if (state.value === 'checked') checkedQuery.value = current
        return
      }
      cancel()
      latest = { content, query: current }
      state.value = 'checking'
      timer = setTimeout(() => void send(current, ids), DEBOUNCE_MS)
    },
    { immediate: true },
  )

  onScopeDispose(cancel)

  return { errors, warnings, state, checkedQuery }
}
