// ABOUTME: Keeps keyboard focus on a control that a request disables while it runs.
// ABOUTME: Browsers move focus to the body when the focused control becomes disabled, and leave it there.

import { nextTick, type ShallowRef } from 'vue'

/**
 * Notes the focused control. Call it before the control becomes disabled, and the returned
 * function once it is enabled again: focus goes back, unless the user has moved it meanwhile. If the
 * control has left the page by then, as in a row that was deleted, focus goes to `heading`.
 */
export function rememberFocus(heading?: Readonly<ShallowRef<HTMLElement | null>>): () => Promise<void> {
  const focused = document.activeElement
  return async () => {
    await nextTick()
    if (focused instanceof HTMLElement && document.activeElement === document.body) focused.focus()
    if (document.activeElement === document.body) heading?.value?.focus()
  }
}
