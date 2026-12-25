// ABOUTME: A line under a page's heading that says what an action did to the whole page.
// ABOUTME: Moves keyboard focus to the heading, since the control that was used is gone.

import { nextTick, ref, watch, type ShallowRef } from 'vue'
import { useAuthStore } from '@/stores/auth'

/** Show `notice` in an element with role="status". A change of the active org clears it. */
export function usePageNotice(heading: Readonly<ShallowRef<HTMLElement | null>>) {
  const auth = useAuthStore()
  const notice = ref('')

  watch(
    () => auth.activeOrgId,
    () => {
      notice.value = ''
    },
  )

  async function announce(text: string) {
    notice.value = text
    await nextTick()
    heading.value?.focus()
  }

  /** Announces once the page has loaded again, unless the active org changed meanwhile. */
  async function announceAfter(load: () => Promise<void>, text: string) {
    const loadedFor = auth.activeOrgId
    await load()
    if (loadedFor === auth.activeOrgId) await announce(text)
  }

  return { notice, announce, announceAfter }
}
