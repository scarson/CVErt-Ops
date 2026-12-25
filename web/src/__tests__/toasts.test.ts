// ABOUTME: Tests that a toast is laid over the page, with the library's own style sheet.
// ABOUTME: vite.config.ts has Vitest process that one style sheet; it drops the others.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { toast } from 'vue-sonner'
import { Toaster } from '@/components/ui/sonner'

describe('Toaster', () => {
  let wrapper: VueWrapper
  afterEach(() => {
    vi.useRealTimers()
    toast.dismiss()
    wrapper.unmount()
  })

  it('shows a toast over the page, where it is seen wherever the page is scrolled', async () => {
    wrapper = mount(Toaster, { attachTo: document.body })
    toast.error('Failed to pause nvd')

    await expect.poll(() => document.querySelector('[data-sonner-toast]')?.textContent).toContain('Failed to pause nvd')
    expect(getComputedStyle(document.querySelector('[data-sonner-toaster]')!).position).toBe('fixed')
  })

  it('leaves a toast up long enough to read two sentences', async () => {
    vi.useFakeTimers()
    wrapper = mount(Toaster, { attachTo: document.body })
    toast.error('Your session has ended.')
    await flushPromises()

    await vi.advanceTimersByTimeAsync(9000)
    expect(document.querySelector('[data-sonner-toast]')).not.toBeNull()
    await vi.advanceTimersByTimeAsync(3000)
    expect(document.querySelector('[data-sonner-toast]')).toBeNull()
  })
})
