// ABOUTME: Sends a settings form's request and keeps its outcome: messages by field, a summary, or success.
// ABOUTME: Runs one request at a time, and keeps keyboard focus where the user can go on.

import { nextTick, ref, shallowRef, watch, type ShallowRef } from 'vue'
import { currentMessage } from '@/composables/useCheckedMessage'
import type { ApiResult } from '@/composables/useOrgResource'
import { isUnconfirmed, splitFieldErrors } from '@/lib/api/problems'
import { rememberFocus } from '@/lib/focus'

export type FieldErrors<K extends string> = Partial<Record<K, string>>

/**
 * `locations` maps a location prefix of the request body to a field name, as in
 * splitFieldErrors. A 409 is shown at the `conflict` field, if there is one. `outdated` runs in
 * place of a message for a 404, and for a 409 without that field: what the form edits is gone, or
 * was created already, so the page must load again. `unconfirmed` gives the text for a request that
 * no answer came back to, when trying again is not simply the next step. `form` is what focusError
 * looks in.
 */
export function useFormSave<K extends string>(options: {
  form?: Readonly<ShallowRef<HTMLElement | null>>
  locations: Record<string, K>
  fallback: string
  conflict?: K
  outdated?: () => void
  unconfirmed?: () => string
}) {
  const { form, locations, fallback, conflict, outdated, unconfirmed } = options

  const saving = ref(false)
  const errors: ShallowRef<FieldErrors<K>> = shallowRef({})
  /** The messages that belong to no field. */
  const summary = ref('')
  /** What to announce when nothing was refused. */
  const outcome = ref('')

  function show(fields: FieldErrors<K>, rest = '', text = '') {
    errors.value = fields
    summary.value = rest
    outcome.value = text
  }

  // The form's own check of its fields, from the first time it ran.
  const latestCheck = shallowRef<() => FieldErrors<K>>(() => ({}))
  watch(
    () => latestCheck.value(),
    (found, before) => {
      const messages = Object.entries<string | undefined>(errors.value).map(([key, shown]) => [
        key,
        currentMessage(shown, before[key as K], found[key as K]),
      ])
      errors.value = Object.fromEntries(messages.filter(([, message]) => message !== ''))
    },
  )

  /**
   * Shows what `check` finds wrong with the fields, focuses the first of them, and tells whether
   * nothing is. Each message then changes with what `check` says of its field, and goes once the
   * field is valid.
   */
  function passes(check: () => FieldErrors<K>): boolean {
    latestCheck.value = check
    show(check())
    if (Object.keys(errors.value).length === 0) return true
    void focusError()
    return false
  }

  /** Sends the request and resolves to its data, or to null when it fails or one is running. */
  async function save<T>(request: () => Promise<ApiResult<T>>): Promise<T | null> {
    if (saving.value) return null
    const returnFocus = rememberFocus()
    show({})
    saving.value = true
    try {
      const { data, error, response } = await request()
      if (response.ok) {
        show({}, '', 'Saved.')
        return data as T
      }
      if (outdated && (response.status === 404 || (response.status === 409 && !conflict))) {
        outdated()
        return null
      }
      if (unconfirmed && isUnconfirmed(response)) {
        show({}, unconfirmed())
        return null
      }
      const { fields, rest } = splitFieldErrors(error, locations, fallback)
      if (response.status === 409 && conflict) {
        show({ [conflict]: rest.join('; ') } as FieldErrors<K>)
      } else {
        // The detail of a 500 is always "internal error", which says less than the fallback.
        show(fields, response.status === 500 ? fallback : rest.join('; '))
      }
    } catch {
      show({}, fallback)
    } finally {
      saving.value = false
      void returnFocus()
    }
    return null
  }

  /** Focuses the first input with an error, which it finds by aria-invalid. */
  async function focusError() {
    await nextTick()
    form?.value?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }

  /** Every message of the last refusal in one text, for a dialog that covers the form. */
  function refusal(): string {
    return [...Object.values<string | undefined>(errors.value), summary.value]
      .filter(Boolean)
      .join('; ')
  }

  return { saving, errors, summary, outcome, show, passes, save, focusError, refusal }
}
