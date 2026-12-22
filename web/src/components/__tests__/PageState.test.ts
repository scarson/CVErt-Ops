// ABOUTME: Tests for the states a page or section shows around its content.
// ABOUTME: Covers each status, the empty state, the live region, retry and the way back.

import { describe, it, expect, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import PageState from '@/components/PageState.vue'

vi.mock('vue-router', async () => ({
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

type Props = InstanceType<typeof PageState>['$props']

const slots = {
  default: '<p data-testid="content">Content</p>',
  empty: '<p data-testid="empty">Nothing yet</p>',
}

function mountState(props: Partial<Props>, extraSlots: Record<string, string> = {}, attachTo?: HTMLElement) {
  return mount(PageState, {
    attachTo,
    props: { status: 'ready', message: '', loadingText: 'Loading rules...', ...props },
    slots: { ...slots, ...extraSlots },
  })
}

describe('PageState', () => {
  it('shows the content beside the live region when ready', () => {
    const wrapper = mountState({ status: 'ready' })
    const live = wrapper.get('[aria-live="polite"]')

    expect(wrapper.find('[data-testid="content"]').exists()).toBe(true)
    expect(live.find('[data-testid="content"]').exists()).toBe(false)
    expect(live.text()).toBe('')
  })

  it('shows the empty slot in the live region instead of the content', () => {
    const wrapper = mountState({ status: 'ready', empty: true })

    expect(wrapper.get('[aria-live="polite"]').find('[data-testid="empty"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="content"]').exists()).toBe(false)
  })

  it.each([
    ['loading', '', 'Loading rules...'],
    ['notFound', 'It may have been deleted.', 'It may have been deleted.'],
    ['suspended', 'This organization is suspended.', 'This organization is suspended.'],
    ['upgrade', 'SSO requires enterprise tier', 'SSO requires enterprise tier'],
    ['forbidden', 'This page needs the owner role or higher.', 'This page needs the owner role or higher.'],
    ['error', 'Failed to load.', 'Failed to load.'],
  ] as const)('shows %s in the live region and no content', (status, message, expected) => {
    // An empty list left from an earlier load must not show beside another status.
    const wrapper = mountState({ status, message, empty: true })

    expect(wrapper.get('[aria-live="polite"]').text()).toContain(expected)
    expect(wrapper.find('[data-testid="content"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="empty"]').exists()).toBe(false)
  })

  it('announces an error as an alert and offers a retry', async () => {
    const wrapper = mountState({ status: 'error', message: 'Failed to load.' })
    expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load.')

    await wrapper.get('[data-testid="retry"]').trigger('click')

    expect(wrapper.emitted('retry')).toHaveLength(1)
  })

  it('keeps keyboard focus in the page when a retry removes its button', async () => {
    const wrapper = mountState({ status: 'error', message: 'Failed to load.' }, {}, document.body)
    const retry = wrapper.get<HTMLButtonElement>('[data-testid="retry"]')
    retry.element.focus()
    await retry.trigger('click')
    await wrapper.setProps({ status: 'loading' })
    expect(document.activeElement).toBe(wrapper.get('[aria-live="polite"]').element)

    await wrapper.setProps({ status: 'ready' })
    expect(document.activeElement).toBe(wrapper.get('[aria-live="polite"]').element)
    wrapper.unmount()
  })

  it.each(['notFound', 'forbidden'] as const)('links back from %s', (status) => {
    const wrapper = mountState({ status, back: { label: 'Back to alert rules', to: '/alert-rules' } })

    expect(wrapper.get('a[href="/alert-rules"]').text()).toBe('Back to alert rules')
  })

  it('shows the notFound slot in place of its own text', () => {
    const wrapper = mountState(
      { status: 'notFound', message: 'It may have been deleted.' },
      { notFound: '<p>Alert rule not found</p>' },
    )

    expect(wrapper.text()).toBe('Alert rule not found')
  })

  it('says above the content that a failed refresh left it out of date', () => {
    const wrapper = mountState({ status: 'ready', stale: true })

    expect(wrapper.get('[aria-live="polite"]').text()).toContain('may be out of date')
    expect(wrapper.find('[data-testid="content"]').exists()).toBe(true)
  })
})
