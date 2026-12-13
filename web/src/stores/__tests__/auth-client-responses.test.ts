// ABOUTME: Tests the auth store's sign-in actions through the real API client against a stubbed fetch.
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
import { PROBLEM_INVALID_CODE, PROBLEM_PENDING_SESSION_INVALID } from '@/lib/api/problems'

type AuthStore = ReturnType<typeof useAuthStore>

const EXPIRED_NOTICE = 'Your sign-in session expired. Sign in again.'

function emptyResponse(status: number) {
  return new Response(null, { status, headers: { 'Content-Length': '0' } })
}

function problemResponse(status: number, problem: Record<string, unknown>) {
  return new Response(JSON.stringify({ status, ...problem }), {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  })
}

// The client reads a failure with no body as `error: undefined` when the
// response says Content-Length 0, and as `error: ''` when the body is empty.
const emptyBodyFailures: [string, () => Response][] = [
  ['429 with Content-Length 0', () => emptyResponse(429)],
  ['429 with an empty body', () => new Response('', { status: 429 })],
]

// Each test queues the responses it expects; any further request (a user
// load, a token refresh) gets an empty 401.
function resetFetch() {
  fetchMock.mockReset()
  fetchMock.mockImplementation(async () => emptyResponse(401))
}

describe('auth store resumeSignIn through the API client', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    resetFetch()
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

describe('auth store sign-in steps through the API client', () => {
  const stepActions: [string, (auth: AuthStore) => Promise<unknown>, string][] = [
    ['startMfaChallenge', (auth) => auth.startMfaChallenge('email_otp'), 'Could not start verification'],
    ['verifyMfa', (auth) => auth.verifyMfa('totp', '123456', false), 'Verification failed'],
    [
      'completeForcedPasswordChange',
      (auth) => auth.completeForcedPasswordChange('a-new-password-1234'),
      'Password change failed',
    ],
  ]

  function storeWithPendingSteps() {
    const auth = useAuthStore()
    auth.pendingSteps = ['mfa_challenge', 'password_reset']
    auth.mfaMethods = ['totp', 'email_otp']
    auth.signInEmail = 'mfa@example.com'
    return auth
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    resetFetch()
  })

  it.each(
    stepActions.flatMap(([name, run, message]) =>
      emptyBodyFailures.map(([failure, response]) => [name, failure, run, message, response] as const),
    ),
  )('%s reports a %s as a failure and keeps the step', async (_name, _failure, run, message, response) => {
    fetchMock.mockResolvedValueOnce(response())
    const auth = storeWithPendingSteps()

    const result = await run(auth)

    expect(result).toEqual({ ok: false, problemType: undefined, error: message })
    // Only the action's own request: the step did not finish the sign-in.
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(auth.pendingSteps).toEqual(['mfa_challenge', 'password_reset'])
    expect(auth.signInEmail).toBe('mfa@example.com')
    expect(auth.signInNotice).toBe('')
  })

  it.each(stepActions)('%s treats a 401 with an empty body as an expired sign-in', async (_name, run) => {
    fetchMock.mockResolvedValueOnce(emptyResponse(401))
    const auth = storeWithPendingSteps()

    const result = await run(auth)

    expect(result).toEqual({ ok: false, problemType: PROBLEM_PENDING_SESSION_INVALID, error: EXPIRED_NOTICE })
    expect(auth.pendingSteps).toEqual([])
    expect(auth.signInNotice).toBe(EXPIRED_NOTICE)
  })

  it('treats an untyped 401 from the forced password change as an expired sign-in', async () => {
    // The server's answer when the browser no longer sends the pending cookie.
    fetchMock.mockResolvedValueOnce(
      problemResponse(401, { type: 'about:blank', title: 'Unauthorized', detail: 'authentication required' }),
    )
    const auth = storeWithPendingSteps()

    const result = await auth.completeForcedPasswordChange('a-new-password-1234')

    expect(result).toEqual({ ok: false, problemType: PROBLEM_PENDING_SESSION_INVALID, error: EXPIRED_NOTICE })
    expect(auth.signInNotice).toBe(EXPIRED_NOTICE)
  })

  it('keeps the step on a wrong code', async () => {
    fetchMock.mockResolvedValueOnce(
      problemResponse(401, { type: PROBLEM_INVALID_CODE, title: 'Unauthorized', detail: 'invalid verification code' }),
    )
    const auth = storeWithPendingSteps()

    const result = await auth.verifyMfa('totp', '000000', false)

    expect(result).toEqual({ ok: false, problemType: PROBLEM_INVALID_CODE, error: 'That code is not correct. Try again.' })
    expect(auth.pendingSteps).toEqual(['mfa_challenge', 'password_reset'])
    expect(auth.signInNotice).toBe('')
  })
})

describe('auth store login through the API client', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    resetFetch()
  })

  it.each(emptyBodyFailures)('reports a %s as a failed login', async (_failure, response) => {
    fetchMock.mockResolvedValueOnce(response())
    const auth = useAuthStore()

    const result = await auth.login('user@example.com', 'password-123456789')

    expect(result).toEqual({ success: false, error: 'Login failed' })
    // Only the login request: no user load followed it.
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(auth.pendingSteps).toEqual([])
  })

  it('reports a 401 with an empty body as wrong credentials', async () => {
    fetchMock.mockResolvedValueOnce(emptyResponse(401))
    const auth = useAuthStore()

    const result = await auth.login('user@example.com', 'wrong-password')

    expect(result).toEqual({ success: false, error: 'Invalid email or password' })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})
