// ABOUTME: Keeps keyboard focus on the page when a dialog closes whose opening button is gone by then.
// ABOUTME: Without it, focus falls to the body, for example after the row with the button was deleted.

import { watch, type ShallowRef } from 'vue'

/**
 * `isOpen` tells whether one of the page's dialogs is open. The function it returns is for the
 * `closeAutoFocus` event of each: it moves focus to the heading if the control that had it when the
 * dialog opened has left the page, and otherwise lets the dialog give focus back.
 */
export function useReturnFocus(isOpen: () => boolean, heading: Readonly<ShallowRef<HTMLElement | null>>) {
  let opener: Element | null = null
  // At once, before the dialog takes focus.
  watch(
    isOpen,
    (open) => {
      if (open) opener = document.activeElement
    },
    { flush: 'sync' },
  )

  return (event: Event) => {
    if (opener?.isConnected) return
    event.preventDefault()
    heading.value?.focus()
  }
}
