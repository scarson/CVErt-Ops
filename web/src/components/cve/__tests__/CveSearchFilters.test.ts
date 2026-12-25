// ABOUTME: Tests for the CVE search filters component.
// ABOUTME: Covers search input rendering, severity filter, KEV filters, and event emission.

import { describe, it, expect, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import CveSearchFilters from '@/components/cve/CveSearchFilters.vue'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ query: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

async function mountFilters(props = {}) {
  return mount(CveSearchFilters, {
    props: {
      query: '',
      severity: '',
      kevOnly: false,
      ransomwareOnly: false,
      ...props,
    },
  })
}

describe('CveSearchFilters', () => {
  describe('rendering', () => {
    it('renders a search input', async () => {
      const wrapper = await mountFilters()

      const input = wrapper.find('input[type="search"]')
      expect(input.exists()).toBe(true)
    })

    it('takes a search text of at most 1000 characters', async () => {
      const wrapper = await mountFilters()

      expect(wrapper.find('input[type="search"]').attributes('maxlength')).toBe('1000')
    })

    it('renders with the provided query value', async () => {
      const wrapper = await mountFilters({ query: 'apache' })

      const input = wrapper.find('input[type="search"]')
      expect((input.element as HTMLInputElement).value).toBe('apache')
    })

    it('renders a search button', async () => {
      const wrapper = await mountFilters()

      const button = wrapper.find('button[type="submit"]')
      expect(button.exists()).toBe(true)
    })

    it('renders severity filter options', async () => {
      const wrapper = await mountFilters()

      const text = wrapper.text()
      expect(text).toContain('Severity')
      expect(wrapper.findAll('#severity-filter option').map((o) => o.attributes('value'))).toEqual([
        '',
        'critical',
        'high',
        'medium',
        'low',
        'none',
      ])
    })
  })

  describe('events', () => {
    it('emits search event on form submit', async () => {
      const wrapper = await mountFilters()

      await wrapper.find('input[type="search"]').setValue('log4j')
      await wrapper.find('form').trigger('submit')

      const events = wrapper.emitted('search')
      expect(events).toBeDefined()
      expect(events![0]).toEqual([
        { query: 'log4j', severity: '', kevOnly: false, ransomwareOnly: false },
      ])
    })

    it('emits search with severity when severity is set via prop', async () => {
      const wrapper = await mountFilters({ query: 'apache', severity: 'critical' })

      await wrapper.find('form').trigger('submit')

      const events = wrapper.emitted('search')
      expect(events).toBeDefined()
      expect(events![0]).toEqual([
        { query: 'apache', severity: 'critical', kevOnly: false, ransomwareOnly: false },
      ])
    })

    it('emits search on Enter key in search input', async () => {
      const wrapper = await mountFilters()

      const input = wrapper.find('input[type="search"]')
      await input.setValue('openssl')
      expect(input.element.closest('form')).toBe(wrapper.find('form').element)
      const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
      input.element.dispatchEvent(enter)
      expect(enter.defaultPrevented).toBe(false)
      // jsdom performs no implicit form submission, so submit the form as a browser would.
      await wrapper.find('form').trigger('submit')

      expect(wrapper.emitted('search')).toEqual([
        [{ query: 'openssl', severity: '', kevOnly: false, ransomwareOnly: false }],
      ])
    })

    it('emits kevOnly and ransomwareOnly when the KEV checkboxes are checked', async () => {
      const wrapper = await mountFilters()

      await wrapper.find('#kev-only-filter').setValue(true)
      await wrapper.find('#ransomware-only-filter').setValue(true)
      await wrapper.find('form').trigger('submit')

      const events = wrapper.emitted('search')
      expect(events![0]).toEqual([
        { query: '', severity: '', kevOnly: true, ransomwareOnly: true },
      ])
    })

    it('emits kevOnly and ransomwareOnly as false after the checkboxes are unchecked', async () => {
      const wrapper = await mountFilters({ kevOnly: true, ransomwareOnly: true })

      await wrapper.find('#kev-only-filter').setValue(false)
      await wrapper.find('#ransomware-only-filter').setValue(false)
      await wrapper.find('form').trigger('submit')

      const events = wrapper.emitted('search')
      expect(events![0]).toEqual([
        { query: '', severity: '', kevOnly: false, ransomwareOnly: false },
      ])
    })
  })

  describe('KEV filters', () => {
    it('renders labelled KEV-only and ransomware-only checkboxes', async () => {
      const wrapper = await mountFilters()

      const kev = wrapper.find('#kev-only-filter')
      const ransomware = wrapper.find('#ransomware-only-filter')
      expect(kev.attributes('type')).toBe('checkbox')
      expect(ransomware.attributes('type')).toBe('checkbox')
      expect((kev.element as HTMLInputElement).labels?.[0]?.textContent).toContain('KEV only')
      expect((ransomware.element as HTMLInputElement).labels?.[0]?.textContent).toContain(
        'Ransomware-linked only',
      )
    })

    it('reflects the kevOnly and ransomwareOnly props', async () => {
      const wrapper = await mountFilters({ kevOnly: true, ransomwareOnly: false })

      expect((wrapper.find('#kev-only-filter').element as HTMLInputElement).checked).toBe(true)
      expect((wrapper.find('#ransomware-only-filter').element as HTMLInputElement).checked).toBe(
        false,
      )
    })
  })
})
