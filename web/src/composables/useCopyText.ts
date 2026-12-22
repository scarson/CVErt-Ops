// ABOUTME: Copies text to the clipboard and keeps the outcome, so a component can show it.
// ABOUTME: Reports a failure where the browser gives no clipboard access, as on a plain HTTP page.

import { ref } from 'vue'

export function useCopyText() {
  const copyState = ref<'none' | 'copied' | 'failed'>('none')

  // Browsers leave navigator.clipboard undefined on a plain HTTP page, and can
  // refuse a copy on any page; both reach the catch.
  async function copyText(text: string) {
    try {
      await navigator.clipboard.writeText(text)
      copyState.value = 'copied'
    } catch {
      copyState.value = 'failed'
    }
  }

  return { copyState, copyText }
}
