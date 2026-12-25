// ABOUTME: Tests for the layout shared by every signed-in page.
// ABOUTME: Covers the NVD attribution notice that the NVD API's terms of use require, and the mobile navigation.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ path: '/cves' })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import AuthenticatedLayout from '@/layouts/AuthenticatedLayout.vue'

describe('AuthenticatedLayout', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
  })

  it('shows the NVD attribution notice word for word in the page footer', () => {
    const wrapper = mount(AuthenticatedLayout)

    const footers = wrapper.findAll('footer')
    expect(footers).toHaveLength(1)
    expect(footers[0]!.text()).toBe(
      'This product uses the NVD API but is not endorsed or certified by the NVD.',
    )
  })

  // A footer inside <main> is not a contentinfo landmark, and would scroll away with the page.
  it('keeps the footer outside the scrolling main region and after it', () => {
    const wrapper = mount(AuthenticatedLayout, { slots: { default: '<p>Page content</p>' } })

    const main = wrapper.get('main')
    expect(main.text()).toBe('Page content')
    expect(main.find('footer').exists()).toBe(false)
    expect(main.element.nextElementSibling).toBe(wrapper.get('footer').element)
  })
  it('opens the mobile navigation as a dialog with a name and no missing description', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const wrapper = mount(AuthenticatedLayout, { attachTo: document.body })
    try {
      await wrapper.get('header button').trigger('click')
      await flushPromises()
      const dialog = document.querySelector('[role="dialog"]')!
      expect(document.getElementById(dialog.getAttribute('aria-labelledby')!)!.textContent).toBe('Navigation')
      expect(dialog.hasAttribute('aria-describedby')).toBe(false)
      expect(warn).not.toHaveBeenCalled()
    } finally {
      wrapper.unmount()
      warn.mockRestore()
    }
  })
})
