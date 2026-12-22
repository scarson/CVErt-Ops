// ABOUTME: Tests for the Previous and Next buttons of a paged list.
// ABOUTME: Covers which buttons are enabled and the events they emit.

import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import PagerButtons from '@/components/PagerButtons.vue'

function mountPager(props: { hasPrev: boolean; hasNext: boolean; disabled?: boolean }) {
  const wrapper = mount(PagerButtons, { props })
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
})
