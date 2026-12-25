// ABOUTME: What the forms of an alert rule and of a saved search share: a name, a query, and the steps of a save.
// ABOUTME: Sends a query only if it changed, and tells the user before it replaces one that was changed elsewhere.

import { computed, nextTick, onScopeDispose, ref, shallowRef, type ShallowRef } from 'vue'
import { useRouter } from 'vue-router'
import { useFormSave } from '@/composables/useFormSave'
import type { ApiResult } from '@/composables/useOrgResource'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { errorsUnder, type FieldError } from '@/lib/api/problems'
import { sameQuery, type EditedQuery, type RuleQuery } from '@/lib/alertRules/draft'

/** A refusal that the form makes itself, without the server or in place of its words. */
export function refusedWith(detail: string): ApiResult<never> {
  return { error: { detail }, response: new Response(null, { status: 412 }) }
}

/**
 * Follows a part of the stored record that a save replaces. The function it returns tells whether
 * a change made elsewhere would be lost, which the user has to hear of once for each such change.
 */
export function trackStored<T>(loaded: T, same: (a: T, b: T) => boolean) {
  let seen = loaded
  return (latest: T, mine: T): boolean => {
    const before = seen
    seen = latest
    return !same(latest, before) && !same(latest, mine)
  }
}

/** The text for changes made elsewhere, such as to the 'conditions' of a 'rule'. */
export function changedElsewhere(parts: string[], record: string): string {
  return `The ${parts.join(' and ')} of this ${record} were changed elsewhere while you were editing. Nothing was saved. Open the ${record} in another tab to see that change, or save again to replace it with yours.`
}

/**
 * `stored` is the record as it was loaded, or null for a new one, and `back` the page that Cancel
 * leads to. `queryAt` is where the body of a request holds the query, and `locations` names the
 * other fields, as for useFormSave. `otherChanges` tells whether a field that is not the name or
 * the query was changed.
 */
export function useQueryForm(options: {
  stored: { name: string; query: RuleQuery } | null
  form: Readonly<ShallowRef<HTMLElement | null>>
  editor: Readonly<ShallowRef<{ focusFirstError: () => Promise<void> } | null>>
  back: string
  queryAt: string
  locations?: Record<string, string>
  fallback: string
  otherChanges: () => boolean
}) {
  const { stored, form, editor, back, queryAt, locations, fallback, otherChanges } = options
  const router = useRouter()

  // The record as the server is known to have it, which decides what a save sends.
  const known = shallowRef(stored)
  const name = ref(stored?.name ?? '')
  const nameChanged = computed(() => name.value !== (known.value?.name ?? ''))
  /** The query as the editor gives it: null while it is unfinished. */
  const edited = shallowRef<EditedQuery>({ query: null, blocked: true, touched: false })
  const queryChanged = computed(() => {
    const { query } = edited.value
    return !known.value || !query || !sameQuery(query, known.value.query)
  })
  const { release } = useUnsavedChanges(
    () => nameChanged.value || otherChanges() || (edited.value.touched && queryChanged.value),
  )
  /** The errors of a refused save that belong to the query, for the editor. */
  const queryErrors = shallowRef<FieldError[]>([])

  const {
    saving,
    errors,
    summary: formError,
    show,
    save: sendForm,
    focusError,
  } = useFormSave<string>({
    form,
    locations: {
      ...locations,
      'body.name': 'name',
      [`${queryAt}.conditions`]: 'query',
      [`${queryAt}.logic`]: 'query',
    },
    fallback,
    conflict: 'name',
  })

  // The page changes a moment after a save, and Save must not send a second record meanwhile.
  const saved = ref(false)
  const busy = computed(() => saving.value || saved.value)
  let left = false
  onScopeDispose(() => (left = true))

  const replacesQuery = stored && trackStored(stored.query, sameQuery)
  /** Whether a save would replace a query that is not the one the user was shown. */
  const losesQuery = (latest: RuleQuery) =>
    queryChanged.value && replacesQuery !== null && replacesQuery(latest, edited.value.query!)

  /**
   * Goes on from the record as it was just read, so that choosing an earlier value again is a change
   * too. A name that was not edited follows the server. The editor keeps showing the query it was
   * opened with, so one that was not edited is still compared with that, and not sent.
   */
  function follow(latest: { name: string; query: RuleQuery }) {
    const query = queryChanged.value ? latest.query : known.value!.query
    if (!nameChanged.value) name.value = latest.name
    known.value = { name: latest.name, query }
  }

  /**
   * Reads the stored record before a save that replaces a part of it, which the API does without
   * a word about changes made meanwhile. Resolves to what stops the save, or to null. The form goes
   * on from the record when `obstacle` stops the save, with `followRecord`.
   */
  async function readAgain<T>(
    read: () => Promise<ApiResult<T>>,
    obstacle: (current: T) => string,
    followRecord: (current: T) => void,
  ): Promise<ApiResult<never> | null> {
    const { data, error, response } = await read()
    if (left) return refusedWith('')
    if (!data) return { error, response }
    const text = obstacle(data)
    if (text === '') return null
    followRecord(data)
    return refusedWith(text)
  }

  /** Sends the request unless something is missing or nothing changed, then opens the page of the result. */
  async function save<T>(request: () => Promise<ApiResult<T>>, pageOf: (result: T) => string) {
    if (busy.value) return
    const nameMissing = name.value.trim() === ''
    show(nameMissing ? { name: 'Enter a name.' } : {})
    // An unchanged query is not sent, so its errors do not stop a new name.
    const queryBlocked = queryChanged.value && edited.value.blocked
    if (queryBlocked) await editor.value?.focusFirstError()
    if (nameMissing) await focusError()
    if (nameMissing || queryBlocked) return

    if (stored && !nameChanged.value && !queryChanged.value && !otherChanges()) {
      void router.push(back)
      return
    }

    queryErrors.value = []
    const result = await sendForm(async () => {
      const answer = await request()
      queryErrors.value = errorsUnder(answer.error, queryAt, ['conditions', 'logic'])
      return answer
    })
    if (left) return
    if (result) {
      saved.value = true
      release()
      try {
        await router.push(pageOf(result))
      } finally {
        saved.value = false
      }
      return
    }
    await nextTick()
    if (errors.value.name) await focusError()
    else if (queryErrors.value.length > 0) await editor.value?.focusFirstError()
  }

  return {
    name,
    nameChanged,
    edited,
    queryChanged,
    queryErrors,
    losesQuery,
    errors,
    formError,
    busy,
    follow,
    readAgain,
    save,
  }
}
