// ABOUTME: Tests how often a rule is loaded again while its activation scan runs.
// ABOUTME: Uses fake timers; covers a hidden tab, slow answers, and leaving the page.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { effectScope, nextTick, ref, type EffectScope } from 'vue'
import { useActivationPolling } from '../useActivationPolling'

let scope: EffectScope
let hidden = false

async function setHidden(value: boolean) {
  hidden = value
  document.dispatchEvent(new Event('visibilitychange'))
  await nextTick()
}

function start(initial: string | undefined, refresh = vi.fn<() => Promise<void>>().mockResolvedValue()) {
  const status = ref(initial)
  scope.run(() => useActivationPolling(status, refresh))
  return { status, refresh }
}

const wait = (seconds: number) => vi.advanceTimersByTimeAsync(seconds * 1000)

describe('useActivationPolling', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    hidden = false
    vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => (hidden ? 'hidden' : 'visible'))
    scope = effectScope()
  })

  afterEach(() => {
    scope.stop()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('asks every 5 seconds for a minute, then every 15', async () => {
    const { refresh } = start('activating')
    await wait(4)
    expect(refresh).not.toHaveBeenCalled()
    await wait(1)
    expect(refresh).toHaveBeenCalledTimes(1)
    await wait(55)
    expect(refresh).toHaveBeenCalledTimes(12)
    await wait(14)
    expect(refresh).toHaveBeenCalledTimes(12)
    await wait(1)
    expect(refresh).toHaveBeenCalledTimes(13)
    await wait(30)
    expect(refresh).toHaveBeenCalledTimes(15)
  })

  it.each([undefined, 'draft', 'active', 'error', 'disabled'])('does not ask while the status is %s', async (status) => {
    const { refresh } = start(status)
    await wait(60)
    expect(refresh).not.toHaveBeenCalled()
  })

  it('starts when an activation starts, stops when it ends, and starts afresh with the next', async () => {
    const { status, refresh } = start('draft')
    status.value = 'activating'
    await nextTick()
    await wait(90)
    refresh.mockClear()
    status.value = 'active'
    await nextTick()
    await wait(60)
    expect(refresh).not.toHaveBeenCalled()

    status.value = 'activating'
    await nextTick()
    await wait(5)
    expect(refresh).toHaveBeenCalledTimes(1)
  })

  it('stops while the tab is hidden, and asks at once when it is visible again', async () => {
    const { refresh } = start('activating')
    await setHidden(true)
    await wait(120)
    expect(refresh).not.toHaveBeenCalled()

    await setHidden(false)
    expect(refresh).toHaveBeenCalledTimes(1)
    // More than a minute has gone by since the activation started.
    await wait(14)
    expect(refresh).toHaveBeenCalledTimes(1)
    await wait(1)
    expect(refresh).toHaveBeenCalledTimes(2)
  })

  it('never has two requests under way', async () => {
    const answers: (() => void)[] = []
    const { refresh } = start(
      'activating',
      vi.fn<() => Promise<void>>().mockImplementation(() => new Promise((resolve) => answers.push(resolve))),
    )
    await wait(5)
    expect(refresh).toHaveBeenCalledTimes(1)
    await wait(30)
    await setHidden(true)
    await setHidden(false)
    await wait(30)
    expect(refresh).toHaveBeenCalledTimes(1)

    answers[0]!()
    await wait(15)
    expect(refresh).toHaveBeenCalledTimes(2)
  })

  it('stops when the page is left, also with a request under way', async () => {
    let answer!: () => void
    const { refresh } = start(
      'activating',
      vi.fn<() => Promise<void>>().mockImplementation(() => new Promise((resolve) => (answer = resolve))),
    )
    await wait(5)
    scope.stop()
    answer()
    await wait(60)
    expect(refresh).toHaveBeenCalledTimes(1)
  })
})
