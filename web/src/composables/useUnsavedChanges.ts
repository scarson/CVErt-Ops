// ABOUTME: Asks the user before a form with unsaved changes is left, by a link, a Cancel button or another org.
// ABOUTME: Forms tell here what they hold; UnsavedChangesDialog asks, and the browser asks before the tab closes.

import { onScopeDispose, readonly, ref, watch } from 'vue'
import type { NavigationGuard } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

// One entry for each form on screen, which tells whether it has unsaved changes.
const forms = new Set<() => boolean>()

let question: { answer: Promise<boolean>; give: (leave: boolean) => void } | null = null
const asking = ref(false)

const hasUnsavedChanges = () => [...forms].some((hasChanges) => hasChanges())

// A save that ends while the question is on screen can leave nothing to ask about.
watch(
  () => asking.value && !hasUnsavedChanges(),
  (nothingToLose) => {
    if (nothingToLose) answerUnsavedChanges(true)
  },
)

function warnBeforeUnload(event: BeforeUnloadEvent) {
  if (hasUnsavedChanges()) event.preventDefault()
}

function remove(form: () => boolean) {
  forms.delete(form)
  if (forms.size > 0) return
  window.removeEventListener('beforeunload', warnBeforeUnload)
  // There is nothing left to ask about, for example after a session that ended meanwhile.
  answerUnsavedChanges(true)
}

/**
 * For a form, with a function that tells whether it has changes to lose. `release` ends the
 * watch over it: its changes are saved, and what follows may close it. `mayClose` resolves to
 * whether the form may go away while the page behind it stays, and asks only about its own changes.
 */
export function useUnsavedChanges(hasChanges: () => boolean): {
  release: () => void
  mayClose: () => Promise<boolean>
} {
  const auth = useAuthStore()
  // Changes belong to the org the form was opened in. When that is no longer the active one, by
  // a switch or because the session ended, they cannot be saved and must not hold anything up.
  const orgId = auth.activeOrgId
  const form = () => auth.activeOrgId === orgId && hasChanges()

  if (forms.size === 0) window.addEventListener('beforeunload', warnBeforeUnload)
  forms.add(form)
  const release = () => remove(form)
  onScopeDispose(release)
  return { release, mayClose: () => (form() ? ask() : Promise.resolve(true)) }
}

function ask(): Promise<boolean> {
  if (!question) {
    let give!: (leave: boolean) => void
    const answer = new Promise<boolean>((resolve) => (give = resolve))
    question = { answer, give }
    asking.value = true
  }
  return question.answer
}

/** Resolves to whether to go on with what closes the forms on screen. Asks only if they have changes to lose. */
export function mayLoseChanges(): Promise<boolean> {
  return hasUnsavedChanges() ? ask() : Promise.resolve(true)
}

/** For the dialog that asks. */
export const isAskingAboutChanges = readonly(asking)

export function answerUnsavedChanges(leave: boolean) {
  question?.give(leave)
  question = null
  asking.value = false
}

/** Forgets the changes in every form on screen, when what they belong to is gone. */
export function dropUnsavedChanges() {
  for (const form of forms) remove(form)
}

/** For the router. A filter in the address leaves the page, and the forms on it, as they are. */
export const unsavedChangesGuard: NavigationGuard = (to, from) => to.path === from.path || mayLoseChanges()
