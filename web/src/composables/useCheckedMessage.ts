// ABOUTME: Keeps an error message that a form's own check gave true while the user corrects the form.
// ABOUTME: A message of the server stays as it is, since only another request can tell whether it still holds.

import { watch, type Ref } from 'vue'

/** What to show in place of `shown` once the check that said `before` says `found`. */
export function currentMessage(shown = '', before = '', found = ''): string {
  return before !== '' && shown === before ? found : shown
}

/** Follows a message that `check` gave: another one takes its place, and none is left once nothing is wrong. */
export function useCheckedMessage(message: Ref<string>, check: () => string) {
  watch(check, (found, before) => {
    message.value = currentMessage(message.value, before, found)
  })
}
