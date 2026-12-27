// ABOUTME: Tests for the read-only value with a Copy button.
// ABOUTME: Covers the clipboard working, refusing, and absent on a plain-HTTP origin.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import CopyField from '@/components/CopyField.vue'

let wrapper: VueWrapper

function mountField() {
  wrapper = mount(CopyField, {
    attachTo: document.body,
    props: { label: 'Signing secret', value: 'whsec_abc', testid: 'signing-secret' },
  })
  return wrapper
}

function stubClipboard(clipboard: { writeText: (text: string) => Promise<void> } | undefined) {
  vi.stubGlobal('navigator', { ...navigator, userAgent: navigator.userAgent, clipboard })
}

describe('CopyField', () => {
  afterEach(() => {
    wrapper.unmount()
    vi.unstubAllGlobals()
  })

  it('shows the value in a read-only field named by the label', () => {
    mountField()
    const input = wrapper.get<HTMLTextAreaElement>('[data-testid="signing-secret"]')

    expect(input.element.tagName).toBe('TEXTAREA') // an input shows one line and cuts a long address off
    expect(input.element.value).toBe('whsec_abc')
    expect(input.element.readOnly).toBe(true)
    expect(wrapper.get('label').attributes('for')).toBe(input.attributes('id'))
    expect(wrapper.get('[data-testid="signing-secret-copy"]').attributes('aria-label')).toBe('Copy Signing secret')
  })

  it('copies the value and announces it', async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue()
    stubClipboard({ writeText })
    mountField()
    expect(wrapper.get('[role="status"]').text()).toBe('')

    await wrapper.get('[data-testid="signing-secret-copy"]').trigger('click')
    await flushPromises()

    expect(writeText).toHaveBeenCalledWith('whsec_abc')
    expect(wrapper.get('[role="status"]').text()).toBe('Copied')
  })

  it.each([
    ['is absent', undefined],
    ['refuses', { writeText: () => Promise.reject(new Error('denied')) }],
  ])('selects the value and says how to copy it when the clipboard %s', async (_name, clipboard) => {
    stubClipboard(clipboard)
    mountField()

    await wrapper.get('[data-testid="signing-secret-copy"]').trigger('click')
    await flushPromises()

    const input = wrapper.get<HTMLTextAreaElement>('[data-testid="signing-secret"]').element
    expect(document.activeElement).toBe(input)
    expect(input.value.slice(input.selectionStart!, input.selectionEnd!)).toBe('whsec_abc')
    expect(wrapper.get('[role="status"]').text()).toBe('Press Ctrl+C to copy')
  })

  it('drops the announcement when the value changes', async () => {
    stubClipboard({ writeText: () => Promise.resolve() })
    mountField()
    await wrapper.get('[data-testid="signing-secret-copy"]').trigger('click')
    await flushPromises()

    await wrapper.setProps({ value: 'whsec_def' })

    expect(wrapper.get('[role="status"]').text()).toBe('')
  })
})
