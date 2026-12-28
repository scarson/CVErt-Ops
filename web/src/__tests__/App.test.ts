// ABOUTME: Tests that the app itself connects its router to the question about unsaved changes.
// ABOUTME: Mounts App with its own router; the forms are covered in unsavedChanges.test.ts.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { effectScope } from 'vue'
import { bodyText, cleanupPortals, clickTestId } from './dom'
import { signIn } from './page'
import { ok } from './fixtures'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'

vi.mock('@/lib/api/client', () => ({ default: { GET: vi.fn<() => unknown>(async () => ok({ items: [] })) } }))

import '@/views/NotFoundView.vue'
import '@/views/WatchlistListView.vue'
import App from '@/App.vue'
import router from '@/router'

describe('App', () => {
  const form = effectScope()
  afterEach(() => {
    form.stop()
    cleanupPortals()
  })

  it('asks before its router leaves a form with unsaved changes', async () => {
    signIn('owner')
    await router.push('/no-such-page')
    const wrapper = mount(App, { attachTo: document.body, global: { plugins: [router] } })
    try {
      form.run(() => useUnsavedChanges(() => true))
      void router.push('/watchlists')
      await flushPromises()
      expect(bodyText()).toContain('Discard your changes?')
      expect(router.currentRoute.value.path).toBe('/no-such-page')

      await clickTestId('confirm-action')
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/watchlists'))
    } finally {
      wrapper.unmount()
    }
  })
})
