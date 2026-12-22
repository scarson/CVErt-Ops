// ABOUTME: Tests for the empty state.
// ABOUTME: Its heading comes right below the page's h1, so no heading level is skipped.

import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import EmptyState from '@/components/EmptyState.vue'

describe('EmptyState', () => {
  it('shows the title as an h2, the description and the action', () => {
    const wrapper = mount(EmptyState, {
      props: { title: 'No reports yet', description: 'A report sends a digest.' },
      slots: { action: '<button>New report</button>' },
    })

    expect(wrapper.get('h2').text()).toBe('No reports yet')
    expect(wrapper.text()).toContain('A report sends a digest.')
    expect(wrapper.get('button').text()).toBe('New report')
  })
})
