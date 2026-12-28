// ABOUTME: What the forms of an alert rule and of a saved search share: a name, a query, and the steps of a save.
// ABOUTME: Sends a query only if it changed, and tells the user before it replaces one that was changed elsewhere.

import { computed, nextTick, onScopeDispose, ref, shallowRef, type ShallowRef } from 'vue'
import { useRouter } from 'vue-router'
import { useFormSave } from '@/composables/useFormSave'
import type { ApiResult } from '@/composables/useOrgResource'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { errorsUnder, isUnconfirmed, MAYBE_SAVED, type FieldError } from '@/lib/api/problems'
import { sameQuery, type EditedQuery, type RuleQuery } from '@/lib/alertRules/draft'

/** A refusal that the form makes itself, without the server or in place of its words. */
export function refusedWith(detail: string): ApiResult<never> {
  return { error: { detail }, response: new Response(null, { status: 412 }) }
}

/**
 * Follows a part of the stored record that a save replaces. `replaces` tells whether a change made
 * elsewhere would be lost, which the user has to hear of once for each such change. `expect` names
 * a value that is no such change: one that the form shows, or that it sent itself.
 */
export function trackStored<T>(loaded: T, same: (a: T, b: T) => boolean) {
  let expected = [loaded]
  return {
    expect: (value: T) => void expected.push(value),
    replaces(latest: T, mine: T): boolean {
      const elsewhere = !expected.some((value) => same(latest, value))
      expected = [latest]
      return elsewhere && !same(latest, mine)
    },
  }
}

const partList = new Intl.ListFormat('en-GB')

/** The text for changes made elsewhere, such as to the 'conditions' of a 'rule'. */
export function changedElsewhere(parts: string[], record: string): string {
  const were = parts.join() === 'name' ? 'was' : 'were'
  return `The ${partList.format(parts)} of this ${record} ${were} changed elsewhere while you were editing. Nothing was saved. Open the ${record} in another tab to see that change, or save again to replace it with yours.`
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

  // The record as the server is known to have it, which decides what a save sends. A part is
  // undefined while a save of it may or may not have been made, and is sent whatever it is.
  const known = shallowRef<{ name?: string; query?: RuleQuery }>(stored ?? { name: '' })
  const name = ref(stored?.name ?? '')
  const nameChanged = computed(() => name.value !== known.value.name)
  /** The query as the editor gives it: null while it is unfinished. */
  const edited = shallowRef<EditedQuery>({ query: null, blocked: true, touched: false })
  const queryChanged = computed(() => {
    const { query } = edited.value
    return !known.value.query || !query || !sameQuery(query, known.value.query)
  })
  const changed = () => nameChanged.value || queryChanged.value || otherChanges()
  const { release } = useUnsavedChanges(
    () => nameChanged.value || otherChanges() || (edited.value.touched && queryChanged.value),
  )
  /** The errors of a refused save that belong to the query, for the editor. */
  const queryErrors = shallowRef<FieldError[]>([])

  const {
    saving,
    errors,
    summary: formError,
    passes,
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

  const storedName = trackStored(stored?.name, (a, b) => a === b)
  const storedQuery = trackStored(stored?.query, (a, b) => sameQuery(a!, b!))
  /** The parts that a save would replace although they are not the ones the user was shown. */
  function lostParts(latest: { name: string; query: RuleQuery }): string[] {
    const lost: string[] = []
    if (nameChanged.value && storedName.replaces(latest.name, name.value)) lost.push('name')
    if (queryChanged.value && storedQuery.replaces(latest.query, edited.value.query!)) lost.push('conditions')
    return lost
  }

  /**
   * Goes on from the record as it was just read, so that choosing an earlier value again is a change
   * too, or from null when what was sent may be saved and could not be read. A name that was not
   * edited follows the server. The editor keeps showing the query it was opened with, so one that
   * was not edited is still compared with that, and not sent.
   */
  function follow(latest: { name: string; query: RuleQuery } | null) {
    const nameEdited = nameChanged.value
    const queryEdited = queryChanged.value
    if (latest && !nameEdited) name.value = latest.name
    known.value = {
      name: nameEdited ? latest?.name : name.value,
      query: queryEdited ? latest?.query : known.value.query,
    }
    if (!latest || !nameChanged.value) storedName.expect(name.value)
    if (queryEdited && (!latest || !queryChanged.value)) storedQuery.expect(edited.value.query!)
  }

  /**
   * Sends the change of a stored record. If it `replaces` a part that others change too, the record
   * is read first, because the API replaces it without a word about changes made meanwhile:
   * `obstacle` gives the reason not to send, or ''. When that stops the save, or no answer comes
   * back, the form goes on from the record with `followRecord`, which gets null if the record could
   * not be read again. A change that turns out to be saved counts as answered.
   */
  async function sendChange<T>(change: {
    replaces: boolean
    read: () => Promise<ApiResult<T>>
    obstacle: (current: T) => string
    followRecord: (current: T | null) => void
    request: () => Promise<ApiResult<T>>
  }): Promise<ApiResult<T>> {
    const { replaces, read, obstacle, followRecord, request } = change
    if (replaces) {
      const { data, error, response } = await read()
      if (left) return refusedWith('')
      if (!data) return { error, response }
      const text = obstacle(data)
      if (text !== '') {
        followRecord(data)
        return refusedWith(text)
      }
    }
    const result = await request()
    if (!isUnconfirmed(result.response)) return result
    const { data, response } = await read()
    followRecord(data ?? null)
    return data && !changed() ? { data, response } : refusedWith(MAYBE_SAVED)
  }

  const missingName = () => (name.value.trim() === '' ? { name: 'Enter a name.' } : {})

  /** Sends the request unless something is missing or nothing changed, then opens the page of the result. */
  async function save<T>(request: () => Promise<ApiResult<T>>, pageOf: (result: T) => string) {
    if (busy.value) return
    const hasName = passes(missingName)
    // An unchanged query is not sent, so its errors do not stop a new name.
    const queryBlocked = queryChanged.value && edited.value.blocked
    if (queryBlocked) await editor.value?.focusFirstError()
    // The name comes first on the page, so it gets the focus of the two.
    if (!hasName) await focusError()
    if (!hasName || queryBlocked) return

    if (stored && !changed()) {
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
    lostParts,
    errors,
    formError,
    busy,
    follow,
    sendChange,
    save,
  }
}
