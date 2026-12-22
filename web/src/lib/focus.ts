// ABOUTME: Keeps keyboard focus on a control that a request disables while it runs.
// ABOUTME: Browsers move focus to the body when the focused control becomes disabled, and leave it there.

import { nextTick } from 'vue'

/**
 * Notes the focused control. Call it before the control becomes disabled, and the returned
 * function once it is enabled again: focus goes back, unless the user has moved it meanwhile.
 */
export function rememberFocus(): () => Promise<void> {
  const focused = document.activeElement
  return async () => {
    await nextTick()
    if (focused instanceof HTMLElement && document.activeElement === document.body) focused.focus()
  }
}
