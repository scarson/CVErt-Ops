// ABOUTME: Tests for the account settings page.
// ABOUTME: Verifies the email, password and two-factor sections.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { makeUser } from '@/__tests__/fixtures'
import AccountView from '../AccountView.vue'

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

const stubs = {
  EmailCard: { template: '<div data-testid="email-card" />' },
  ChangePasswordCard: { template: '<div data-testid="password-card" />' },
  MfaSettingsCard: { template: '<div data-testid="mfa-card" />' },
}

function signIn() {
  useAuthStore().user = makeUser({ email: 'me@example.com', display_name: 'Me' })
}

function mountView() {
  return mount(AccountView, { global: { stubs } })
}

describe('AccountView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  it('shows the email, password and two-factor sections', () => {
    signIn()
    const wrapper = mountView()

    expect(wrapper.find('h1').text()).toBe('Account')
    expect(wrapper.find('[data-testid="email-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="password-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="mfa-card"]').exists()).toBe(true)
  })
})
