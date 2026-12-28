// ABOUTME: Tests for the one-time recovery code display.
// ABOUTME: Covers listing, copy and its failure, download, the required acknowledgment, and the no-codes warning.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import RecoveryCodesDisplay from '../RecoveryCodesDisplay.vue'

const CODES = ['abcde-12345', 'fghij-67890']

// The globals these tests replace, as they were before the first test.
const replaced = (
  [
    [navigator, 'clipboard'],
    [URL, 'createObjectURL'],
    [URL, 'revokeObjectURL'],
  ] as [object, string][]
).map(([target, key]) => [target, key, Object.getOwnPropertyDescriptor(target, key)] as const)

describe('RecoveryCodesDisplay', () => {
  const writeText = vi.fn<(text: string) => Promise<void>>()

  beforeEach(() => {
    writeText.mockReset().mockResolvedValue()
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
  })

  afterEach(() => {
    vi.restoreAllMocks()
    for (const [target, key, descriptor] of replaced) {
      if (descriptor) Object.defineProperty(target, key, descriptor)
      else Reflect.deleteProperty(target, key)
    }
  })

  it('lists every code', () => {
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })

    for (const code of CODES) {
      expect(wrapper.text()).toContain(code)
    }
  })

  it('keeps Continue disabled until the user confirms saving the codes', async () => {
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })
    const button = wrapper.find('[data-testid="recovery-codes-done"]')

    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.find('input#recovery-codes-saved').setValue(true)
    expect(button.attributes('disabled')).toBeUndefined()

    await button.trigger('click')
    expect(wrapper.emitted('done')).toHaveLength(1)
  })

  it('copies all codes, one per line', async () => {
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })

    await wrapper.find('[data-testid="copy-recovery-codes"]').trigger('click')
    await flushPromises()

    expect(writeText).toHaveBeenCalledWith('abcde-12345\nfghij-67890')
    expect(wrapper.find('[data-testid="copy-recovery-codes"]').text()).toBe('Copied')
    expect(wrapper.find('[data-testid="copy-failed"]').exists()).toBe(false)
  })

  // Browsers define navigator.clipboard only for HTTPS and localhost pages.
  it.each([
    ['the page has no clipboard access', undefined],
    [
      'the browser refuses the copy',
      { writeText: () => Promise.reject(new DOMException('denied', 'NotAllowedError')) },
    ],
  ])('says the codes were not copied and lets the user go on when %s', async (_, clipboard) => {
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: clipboard })
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })

    await wrapper.find('[data-testid="copy-recovery-codes"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="copy-failed"]').attributes('role')).toBe('alert')
    expect(wrapper.find('[data-testid="copy-failed"]').text()).toContain('could not be copied')
    expect(wrapper.find('[data-testid="copy-recovery-codes"]').text()).toBe('Copy all')
    expect(wrapper.text()).toContain(CODES[0])

    await wrapper.find('input#recovery-codes-saved').setValue(true)
    await wrapper.find('[data-testid="recovery-codes-done"]').trigger('click')
    expect(wrapper.emitted('done')).toHaveLength(1)
  })

  it('does not go on saying the codes are copied when a second copy fails', async () => {
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })
    const button = wrapper.find('[data-testid="copy-recovery-codes"]')
    await button.trigger('click')
    await flushPromises()

    writeText.mockRejectedValueOnce(new DOMException('denied', 'NotAllowedError'))
    await button.trigger('click')
    await flushPromises()

    expect(button.text()).toBe('Copy all')
    expect(wrapper.find('[data-testid="copy-failed"]').exists()).toBe(true)

    await button.trigger('click')
    await flushPromises()

    expect(button.text()).toBe('Copied')
    expect(wrapper.find('[data-testid="copy-failed"]').exists()).toBe(false)
  })

  it('downloads the codes as a text file', async () => {
    const createObjectURL = vi.fn<(obj: Blob) => string>(() => 'blob:codes')
    const revokeObjectURL = vi.fn<(url: string) => void>()
    Object.assign(URL, { createObjectURL, revokeObjectURL })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: CODES } })

    await wrapper.find('[data-testid="download-recovery-codes"]').trigger('click')

    const blob = createObjectURL.mock.calls[0]![0]
    expect(await blob.text()).toContain('abcde-12345\nfghij-67890')
    expect(click).toHaveBeenCalled()
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:codes')
  })

  it('warns and allows continuing when no codes were returned', async () => {
    const wrapper = mount(RecoveryCodesDisplay, { props: { codes: [] } })

    expect(wrapper.find('[role="alert"]').text()).toContain('could not be generated')
    expect(wrapper.find('input#recovery-codes-saved').exists()).toBe(false)
    await wrapper.find('[data-testid="recovery-codes-done"]').trigger('click')
    expect(wrapper.emitted('done')).toHaveLength(1)
  })
})
