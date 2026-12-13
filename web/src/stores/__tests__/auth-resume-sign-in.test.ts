// ABOUTME: Tests the auth store's sign-in restore through the real API client against a stubbed fetch.
// ABOUTME: Covers responses whose shape only the real client produces, such as error responses with an empty body.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'

// The API client captures globalThis.fetch and globalThis.Request when its
// module loads, so both are replaced before the store (and through it the
// client) is imported. Node's Request rejects the client's relative URLs,
// which a browser resolves against the page, so this one resolves them
// against a fixed origin.
const fetchMock = vi.hoisted(() => {
  const BaseRequest = globalThis.Request
  globalThis.Request = class extends BaseRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === 'string' ? new URL(input, 'http://localhost') : input, init)
    }
  }
  const mock = vi.fn<typeof fetch>()
  globalThis.fetch = mock
  return mock
})

import { useAuthStore } from '../auth'

describe('auth store resumeSignIn through the API client', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    fetchMock.mockReset()
  })

  it('restores the pending sign-in from a JSON answer', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ pending: ['mfa_challenge'], methods: ['totp'], email: 'fed@example.com' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    const auth = useAuthStore()

    const result = await auth.resumeSignIn()

    expect(result).toEqual({ ok: true })
    expect(auth.pendingSteps).toEqual(['mfa_challenge'])
    expect(auth.signInEmail).toBe('fed@example.com')
  })

  it.each([
    ['429 with Content-Length 0', () => new Response(null, { status: 429, headers: { 'Content-Length': '0' } })],
    ['429 with an empty body', () => new Response('', { status: 429 })],
    ['503 with Content-Length 0', () => new Response(null, { status: 503, headers: { 'Content-Length': '0' } })],
    ['503 with an empty body', () => new Response('', { status: 503 })],
  ])('reports a %s as a failure, not an expired sign-in', async (_name, response) => {
    fetchMock.mockResolvedValueOnce(response())
    const auth = useAuthStore()

    const result = await auth.resumeSignIn()

    expect(result).toEqual({ ok: false, problemType: undefined, error: 'Could not continue sign-in' })
    expect(auth.signInNotice).toBe('')
    expect(auth.pendingSteps).toEqual([])
  })

  it('reports the problem detail of a failure that has one', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ title: 'Too Many Requests', status: 429, detail: 'rate limit exceeded' }), {
        status: 429,
        headers: { 'Content-Type': 'application/problem+json' },
      }),
    )
    const auth = useAuthStore()

    const result = await auth.resumeSignIn()

    expect(result.ok).toBe(false)
    expect(result.error).toBe('rate limit exceeded')
    expect(auth.signInNotice).toBe('')
  })

  it('treats a 401 with an empty body as an expired sign-in', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401, headers: { 'Content-Length': '0' } }))
    const auth = useAuthStore()

    const result = await auth.resumeSignIn()

    expect(result.ok).toBe(false)
    expect(auth.signInNotice).toBe('Your sign-in session expired. Sign in again.')
  })
})
