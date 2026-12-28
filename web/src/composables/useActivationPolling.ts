// ABOUTME: Loads an alert rule again and again while its activation scan runs, to see when it ends.
// ABOUTME: Asks less often after a minute, and not while the browser tab is hidden.

import { onScopeDispose, watch, type Ref } from 'vue'
import { useDocumentVisibility } from '@vueuse/core'

const FIRST_MINUTE_MS = 60_000
const FAST_MS = 5_000
// The organization's sessions and API keys share one allowance of requests per minute.
const SLOW_MS = 15_000

export function useActivationPolling(status: Ref<string | undefined>, refresh: () => Promise<void>) {
  const visibility = useDocumentVisibility()

  let timer: ReturnType<typeof setTimeout> | undefined
  let startedAt = 0
  let asking = false
  let active = false

  function schedule() {
    clearTimeout(timer)
    const delay = Date.now() - startedAt < FIRST_MINUTE_MS ? FAST_MS : SLOW_MS
    timer = setTimeout(ask, delay)
  }

  async function ask() {
    clearTimeout(timer)
    if (asking) return
    asking = true
    await refresh()
    asking = false
    if (active) schedule()
  }

  function stop() {
    active = false
    clearTimeout(timer)
  }

  watch(
    [() => status.value === 'activating', visibility],
    ([activating, visible], [wasActivating]) => {
      stop()
      if (activating && !wasActivating) startedAt = Date.now()
      if (!activating || visible !== 'visible') return
      active = true
      // Back in a tab that was hidden, what is on screen may be long out of date.
      if (wasActivating) void ask()
      else schedule()
    },
    { immediate: true },
  )

  onScopeDispose(stop)
}
