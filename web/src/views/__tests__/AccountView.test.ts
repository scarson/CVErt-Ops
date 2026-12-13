// ABOUTME: Tests for the account settings page.
// ABOUTME: Verifies the password and two-factor sections.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import AccountView from '../AccountView.vue'

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

const stubs = {
  ChangePasswordCard: { template: '<div data-testid="password-card" />' },
  MfaSettingsCard: { template: '<div data-testid="mfa-card" />' },
}

function signIn() {
  useAuthStore().user = {
    user_id: 'u1',
    email: 'me@example.com',
    display_name: 'Me',
    is_site_admin: false,
    force_password_reset: false,
    has_password: true,
    orgs: [],
  }
}

function mountView() {
  return mount(AccountView, { global: { stubs } })
}

describe('AccountView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  it('shows the password and two-factor sections', () => {
    signIn()
    const wrapper = mountView()

    expect(wrapper.find('h1').text()).toBe('Account')
    expect(wrapper.find('[data-testid="password-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="mfa-card"]').exists()).toBe(true)
  })
})
