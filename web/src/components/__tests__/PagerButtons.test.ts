// ABOUTME: Tests for the Previous and Next buttons of a paged list.
// ABOUTME: Covers which buttons are enabled, the events they emit and where keyboard focus goes.

import { describe, it, expect, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { loseFocus } from '@/__tests__/dom'
import PagerButtons from '@/components/PagerButtons.vue'

function mountPager(props: { hasPrev: boolean; hasNext: boolean; disabled?: boolean }, attachTo?: HTMLElement) {
  const wrapper = mount(PagerButtons, { props, attachTo })
  return {
    wrapper,
    prev: wrapper.get<HTMLButtonElement>('[data-testid="prev-page"]'),
    next: wrapper.get<HTMLButtonElement>('[data-testid="next-page"]'),
  }
}

describe('PagerButtons', () => {
  it.each([
    [{ hasPrev: false, hasNext: true }, true, false],
    [{ hasPrev: true, hasNext: false }, false, true],
    [{ hasPrev: true, hasNext: true, disabled: true }, true, true],
  ])('with %o', (props, prevDisabled, nextDisabled) => {
    const { prev, next } = mountPager(props)

    expect(prev.element.disabled).toBe(prevDisabled)
    expect(next.element.disabled).toBe(nextDisabled)
  })

  it('emits prev and next', async () => {
    const { wrapper, prev, next } = mountPager({ hasPrev: true, hasNext: true })
    await prev.trigger('click')
    await next.trigger('click')
    await next.trigger('click')

    expect(wrapper.emitted('prev')).toHaveLength(1)
    expect(wrapper.emitted('next')).toHaveLength(2)
  })

  describe('keyboard focus', () => {
    let pager: ReturnType<typeof mountPager>

    // Presses a button and lets the page disable it, which takes focus from it.
    async function press(button: 'prev' | 'next', whileLoading: { hasPrev: boolean; hasNext: boolean; disabled?: boolean }) {
      pager = mountPager({ hasPrev: true, hasNext: true }, document.body)
      pager[button].element.focus()
      await pager[button].trigger('click')
      await pager.wrapper.setProps(whileLoading)
      expect(pager[button].element.disabled).toBe(true)
      loseFocus()
    }

    afterEach(() => pager.wrapper.unmount())

    it('returns to the pressed button when the page has loaded', async () => {
      await press('next', { hasPrev: true, hasNext: true, disabled: true })
      await pager.wrapper.setProps({ disabled: false })

      expect(document.activeElement).toBe(pager.next.element)
    })

    it('returns to Next once its cursor is known, on a page that does not disable the pager', async () => {
      await press('next', { hasPrev: true, hasNext: false })
      expect(document.activeElement).toBe(document.body)
      await pager.wrapper.setProps({ hasNext: true })

      expect(document.activeElement).toBe(pager.next.element)
    })

    it.each([
      ['next', 'prev', { hasPrev: true, hasNext: false }],
      ['prev', 'next', { hasPrev: false, hasNext: true }],
    ] as const)('goes from %s to %s at the end of the list', async (pressed, other, loaded) => {
      await press(pressed, { ...loaded, disabled: true })
      await pager.wrapper.setProps({ disabled: false })

      expect(document.activeElement).toBe(pager[other].element)
    })

    it('stays where the user moved it while the page loaded', async () => {
      await press('next', { hasPrev: true, hasNext: true, disabled: true })
      const elsewhere = document.body.appendChild(document.createElement('button'))
      elsewhere.focus()
      await pager.wrapper.setProps({ disabled: false })

      expect(document.activeElement).toBe(elsewhere)
      elsewhere.remove()
    })
  })
})
