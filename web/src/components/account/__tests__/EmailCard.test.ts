// ABOUTME: Tests for the account page's email card.
// ABOUTME: Covers both states of the address, sending the verification email, its refusal, and a verification done elsewhere.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

import client from '@/lib/api/client'
import { makeUser, ok, problem } from '@/__tests__/fixtures'
import { useAuthStore } from '@/stores/auth'
import EmailCard from '../EmailCard.vue'

const GET = vi.mocked(client.GET as (...args: unknown[]) => Promise<unknown>)
const POST = vi.mocked(client.POST as (...args: unknown[]) => Promise<unknown>)

const EMAIL = 'me@example.com'

describe('EmailCard', () => {
  let wrapper: VueWrapper
  // Whether the server has the address as verified.
  let verified: boolean

  /** Shows the card to a user whose address the page has loaded as verified or not. */
  async function mountCard(loadedAsVerified: boolean) {
    useAuthStore().user = makeUser({ email: EMAIL, email_verified: loadedAsVerified })
    wrapper = mount(EmailCard, { attachTo: document.body })
    await flushPromises()
  }

  const button = () => wrapper.find('button')

  async function send() {
    button().element.focus()
    await button().trigger('click')
    await flushPromises()
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.resetAllMocks()
    verified = false
    GET.mockImplementation(async () => ok(makeUser({ email: EMAIL, email_verified: verified })))
  })

  afterEach(() => wrapper.unmount())

  it('shows a verified address, with nothing to send', async () => {
    await mountCard(true)

    expect(wrapper.text()).toContain(EMAIL)
    expect(wrapper.get('[data-testid="email-state"]').text()).toBe('Verified')
    expect(button().exists()).toBe(false)
    expect(GET).not.toHaveBeenCalled()
  })

  it('sends the verification email for an address that is not verified', async () => {
    POST.mockResolvedValue(ok({ message: 'Verification email sent.' }))
    await mountCard(false)
    expect(wrapper.get('[data-testid="email-state"]').text()).toBe('Not verified')

    await send()

    expect(POST).toHaveBeenCalledExactlyOnceWith('/auth/resend-verification')
    expect(wrapper.get('[role="status"]').text()).toBe('Verification email sent.')
    expect(wrapper.get('[data-testid="email-state"]').text()).toBe('Not verified')
  })

  it('shows why no email was sent', async () => {
    const refusal = 'This server has no mail server configured, so it cannot send email.'
    POST.mockResolvedValue(problem(503, undefined, refusal))
    await mountCard(false)

    await send()

    expect(wrapper.get('[role="alert"]').text()).toBe(refusal)
    expect(wrapper.get('[role="status"]').text()).toBe('')
  })

  it('shows a verification from another tab or browser when it opens', async () => {
    verified = true
    await mountCard(false)

    expect(wrapper.get('[data-testid="email-state"]').text()).toBe('Verified')
    expect(button().exists()).toBe(false)
  })

  it('shows a verification from elsewhere after the server says that there is one', async () => {
    POST.mockResolvedValue(ok({ message: 'Email already verified.' }))
    await mountCard(false)
    verified = true

    await send()

    expect(wrapper.get('[data-testid="email-state"]').text()).toBe('Verified')
    expect(button().exists()).toBe(false)
    // The button is gone, and with it the place where the keyboard was.
    expect(document.activeElement?.textContent).toBe('Email address')
  })

  it.each([
    ['is refused', () => Promise.resolve(problem(500, undefined, 'internal error'))],
    ['is not JSON', () => Promise.reject(new SyntaxError('Unexpected token <'))],
  ])('keeps what is known when the answer about the account %s', async (_name, answer) => {
    GET.mockImplementation(answer)
    POST.mockResolvedValue(ok({ message: 'Verification email sent.' }))
    await mountCard(false)

    await send()

    expect(wrapper.text()).toContain(EMAIL)
    expect(wrapper.get('[role="status"]').text()).toBe('Verification email sent.')
  })
})
