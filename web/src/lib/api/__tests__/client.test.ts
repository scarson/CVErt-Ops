// ABOUTME: Tests for the API client configuration.
// ABOUTME: Verifies CSRF header injection, 401 refresh interceptor, and network-failure handling.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { MergedOptions } from 'openapi-fetch'
import { makeWatchlist } from '@/__tests__/fixtures'

// Helper to build the MiddlewareCallbackParams shape that openapi-fetch expects.
function middlewareParams(request: Request) {
  return {
    request,
    schemaPath: '/test' as const,
    params: {},
    id: 'test-id',
    options: {} as MergedOptions,
  }
}

describe('CSRF middleware', () => {
  it('adds X-Requested-By header to POST requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'POST',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBe('CVErt-Ops')
  })

  it('adds X-Requested-By header to PUT requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'PUT',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBe('CVErt-Ops')
  })

  it('adds X-Requested-By header to PATCH requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'PATCH',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBe('CVErt-Ops')
  })

  it('adds X-Requested-By header to DELETE requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'DELETE',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBe('CVErt-Ops')
  })

  it('does not add X-Requested-By header to GET requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'GET',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    // For GET, the middleware returns the request unmodified (no header).
    expect((result as Request).headers.get('X-Requested-By')).toBeNull()
  })

  it('does not add X-Requested-By header to HEAD requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'HEAD',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBeNull()
  })

  it('does not add X-Requested-By header to OPTIONS requests', async () => {
    const { csrfMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/test', {
      method: 'OPTIONS',
    })
    const result = await csrfMiddleware.onRequest!(middlewareParams(request))
    expect((result as Request).headers.get('X-Requested-By')).toBeNull()
  })
})

describe('refresh middleware', () => {
  let originalFetch: typeof globalThis.fetch
  let originalLocation: Location

  beforeEach(() => {
    originalFetch = globalThis.fetch
    // Save and mock window.location for redirect tests.
    originalLocation = window.location
    Object.defineProperty(window, 'location', {
      writable: true,
      value: { ...originalLocation, href: '' },
    })
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    Object.defineProperty(window, 'location', {
      writable: true,
      value: originalLocation,
    })
    vi.restoreAllMocks()
  })

  it('passes through non-401 responses unchanged', async () => {
    const { refreshMiddleware } = await import('../client')
    const request = new Request('http://localhost/api/v1/cves')
    const response = new Response('ok', { status: 200 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response,
    })

    expect((result as Response).status).toBe(200)
  })

  it('does not attempt refresh for auth endpoints', async () => {
    const { refreshMiddleware } = await import('../client')
    const fetchMock = vi.fn<typeof fetch>()
    globalThis.fetch = fetchMock

    const loginRequest = new Request('http://localhost/api/v1/auth/login')
    const loginResponse = new Response('unauthorized', { status: 401 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(loginRequest),
      response: loginResponse,
    })

    expect((result as Response).status).toBe(401)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each([
    '/auth/logout',
    '/auth/register',
    '/auth/forgot-password',
    '/auth/reset-password',
    '/auth/verify-email',
    '/auth/mfa/challenge',
    '/auth/mfa/verify',
    '/auth/sign-in-state',
  ])('does not attempt refresh for the sign-in endpoint %s', async (path) => {
    const { refreshMiddleware } = await import('../client')
    const fetchMock = vi.fn<typeof fetch>()
    globalThis.fetch = fetchMock

    const request = new Request(`http://localhost/api/v1${path}`, { method: 'POST' })
    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response: new Response('unauthorized', { status: 401 }),
    })

    expect((result as Response).status).toBe(401)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each(['/auth/me', '/auth/mfa/methods'])(
    'refreshes and retries on 401 from the signed-in endpoint %s',
    async (path) => {
      const { refreshMiddleware } = await import('../client')
      const fetchMock = vi.fn<typeof fetch>()
      fetchMock.mockResolvedValueOnce(new Response('', { status: 200 }))
      fetchMock.mockResolvedValueOnce(new Response('{}', { status: 200 }))
      globalThis.fetch = fetchMock

      const result = await refreshMiddleware.onResponse!({
        ...middlewareParams(new Request(`http://localhost/api/v1${path}`)),
        response: new Response('unauthorized', { status: 401 }),
      })

      expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/auth/refresh')
      expect((result as Response).status).toBe(200)
    },
  )

  it('does not refresh when the 401 carries a typed problem', async () => {
    const { refreshMiddleware } = await import('../client')
    const fetchMock = vi.fn<typeof fetch>()
    globalThis.fetch = fetchMock

    const request = new Request('http://localhost/api/v1/auth/mfa/recovery-codes/regenerate', {
      method: 'POST',
    })
    const response = new Response(
      JSON.stringify({ type: 'urn:cvert:error:invalid-password', status: 401, detail: 'current password incorrect' }),
      { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
    )

    const result = (await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response,
    })) as Response

    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.status).toBe(401)
    expect(await result.json()).toMatchObject({ type: 'urn:cvert:error:invalid-password' })
  })

  it('does not attempt refresh for the refresh endpoint itself', async () => {
    const { refreshMiddleware } = await import('../client')
    const fetchMock = vi.fn<typeof fetch>()
    globalThis.fetch = fetchMock

    const refreshRequest = new Request('http://localhost/api/v1/auth/refresh')
    const refreshResponse = new Response('unauthorized', { status: 401 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(refreshRequest),
      response: refreshResponse,
    })

    expect((result as Response).status).toBe(401)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('attempts refresh and retries on 401 from a regular endpoint', async () => {
    const { refreshMiddleware } = await import('../client')
    const retryResponse = new Response('ok', { status: 200 })

    const fetchMock = vi.fn<typeof fetch>()
    // First call: refresh succeeds.
    fetchMock.mockResolvedValueOnce(new Response('', { status: 200 }))
    // Second call: retry the original request.
    fetchMock.mockResolvedValueOnce(retryResponse)
    globalThis.fetch = fetchMock

    const request = new Request('http://localhost/api/v1/cves')
    const response = new Response('unauthorized', { status: 401 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response,
    })

    // Refresh call should have been made.
    expect(fetchMock).toHaveBeenCalledTimes(2)
    // First call is the refresh.
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/auth/refresh')
    // The result should be the retry response.
    expect((result as Response).status).toBe(200)
  })

  it('returns a 503 problem response when the retry after refresh fails to send', async () => {
    const { refreshMiddleware } = await import('../client')

    const fetchMock = vi.fn<typeof fetch>()
    // Refresh succeeds.
    fetchMock.mockResolvedValueOnce(new Response('', { status: 200 }))
    // Retry never reaches the server.
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    globalThis.fetch = fetchMock

    const request = new Request('http://localhost/api/v1/cves')
    const response = new Response('unauthorized', { status: 401 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response,
    })

    expect((result as Response).status).toBe(503)
  })

  it('says what to do in place of the 401 when the refresh fails', async () => {
    const { refreshMiddleware } = await import('../client')

    const fetchMock = vi.fn<typeof fetch>()
    // Refresh returns 401 (failure).
    fetchMock.mockResolvedValueOnce(new Response('', { status: 401 }))
    globalThis.fetch = fetchMock

    const request = new Request('http://localhost/api/v1/cves')
    const response = new Response('unauthorized', { status: 401 })

    const result = await refreshMiddleware.onResponse!({
      ...middlewareParams(request),
      response,
    })

    expect((result as Response).status).toBe(401)
    const problem = (await (result as Response).json()) as { status: number; detail: string }
    expect(problem.status).toBe(401)
    expect(problem.detail).toContain('Your session has ended or could not be renewed.')
  })
})

describe('retry of a request with a body after a token refresh', () => {
  const orgID = '11111111-2222-3333-4444-555555555555'
  const watchlistID = '66666666-7777-8888-9999-000000000000'
  // Node's Request rejects the client's relative base URL, so tests pass an absolute one.
  const baseUrl = 'http://localhost/api/v1'
  let originalFetch: typeof globalThis.fetch

  beforeEach(() => {
    originalFetch = globalThis.fetch
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.restoreAllMocks()
  })

  type SentRequest = { url: string; method: string; csrf: string | null; body: string }

  async function record(request: Request): Promise<SentRequest> {
    return {
      url: request.url,
      method: request.method,
      csrf: request.headers.get('X-Requested-By'),
      body: await request.text(),
    }
  }

  // The first attempt reads the request body, as a real fetch does, and answers
  // 401. The refresh succeeds, and the retry is answered with retryResponse.
  function expiredTokenServer(retryResponse: () => Response) {
    const firstAttempts: SentRequest[] = []
    const retries: SentRequest[] = []
    const firstFetch = vi.fn<typeof fetch>(async (input) => {
      firstAttempts.push(await record(input as Request))
      return new Response('unauthorized', { status: 401 })
    })
    globalThis.fetch = vi.fn<typeof fetch>(async (input) => {
      if (input === '/api/v1/auth/refresh') {
        return new Response('', { status: 200 })
      }
      retries.push(await record(input as Request))
      return retryResponse()
    })
    return { firstFetch, firstAttempts, retries }
  }

  it('resends a POST with the same body', async () => {
    const { default: client } = await import('../client')
    const created = makeWatchlist({ id: watchlistID, name: 'Edge', description: undefined, item_count: 0 })
    const server = expiredTokenServer(
      () => new Response(JSON.stringify(created), { status: 201, headers: { 'Content-Type': 'application/json' } }),
    )
    const body = { name: 'Edge', description: null, group_id: null }

    const { data, response } = await client.POST('/orgs/{org_id}/watchlists', {
      baseUrl,
      fetch: server.firstFetch,
      params: { path: { org_id: orgID } },
      body,
    })

    expect(response.status).toBe(201)
    expect(data).toEqual(created)
    expect(server.firstAttempts).toHaveLength(1)
    expect(server.retries).toEqual([
      {
        url: `${baseUrl}/orgs/${orgID}/watchlists`,
        method: 'POST',
        csrf: 'CVErt-Ops',
        body: JSON.stringify(body),
      },
    ])
  })

  it('resends a PATCH with the same body', async () => {
    const { default: client } = await import('../client')
    const server = expiredTokenServer(
      () => new Response(JSON.stringify(makeWatchlist({ id: watchlistID, name: 'Renamed' })), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    const body = { name: 'Renamed' }

    const { response } = await client.PATCH('/orgs/{org_id}/watchlists/{id}', {
      baseUrl,
      fetch: server.firstFetch,
      params: { path: { org_id: orgID, id: watchlistID } },
      body,
    })

    expect(response.status).toBe(200)
    expect(server.retries).toEqual([
      {
        url: `${baseUrl}/orgs/${orgID}/watchlists/${watchlistID}`,
        method: 'PATCH',
        csrf: 'CVErt-Ops',
        body: JSON.stringify(body),
      },
    ])
  })
})

// A LockManager that queues requests per name and grants each one only after
// the previous holder's callback settles, as browsers do across tabs. A queued
// request whose signal aborts rejects with AbortError and never runs.
class QueueingLockManager {
  private tails = new Map<string, Promise<unknown>>()
  held = new Set<string>()

  request<T>(
    name: string,
    options: { signal?: AbortSignal },
    callback: (lock: { name: string }) => Promise<T>,
  ): Promise<T> {
    const previous = this.tails.get(name) ?? Promise.resolve()
    const signal = options.signal
    const aborted = new Promise<never>((_, reject) => {
      signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
    })
    // Waits for the previous holder; a queued request that aborts first leaves the
    // queue without running, and the next request waits only for the real holder.
    const turn = Promise.race([previous, aborted])
    const granted = turn.then(async () => {
      this.held.add(name)
      try {
        return await callback({ name })
      } finally {
        this.held.delete(name)
      }
    })
    this.tails.set(
      name,
      Promise.all([previous, granted.catch(() => undefined)]).then(() => undefined),
    )
    return granted
  }
}

// A backend shared by every simulated tab: one cookie jar, so a refresh by any
// tab makes the session valid for all of them. The first refreshFailures refresh
// calls answer 401, and the first stalledCalls calls of any kind never answer
// until their signal aborts.
function sharedBackend({ refreshFailures = 0, stalledCalls = 0 } = {}) {
  let sessionValid = false
  let releaseRefresh: () => void = () => {}
  const refreshGate = new Promise<void>((resolve) => {
    releaseRefresh = resolve
  })
  const calls: string[] = []
  const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
    const url = input instanceof Request ? new URL(input.url).pathname : String(input)
    calls.push(url)
    if (calls.length <= stalledCalls) {
      return new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
      })
    }
    if (url === '/api/v1/auth/refresh') {
      await refreshGate
      if (refreshFailures > 0) {
        refreshFailures--
        return new Response('', { status: 401 })
      }
      sessionValid = true
      return new Response('', { status: 200 })
    }
    return new Response(sessionValid ? '{}' : 'unauthorized', { status: sessionValid ? 200 : 401 })
  })
  return { fetchMock, calls, releaseRefresh: () => releaseRefresh() }
}

// Imports a fresh copy of the client module, standing in for one browser tab
// with its own in-tab single-flight state.
async function openTab() {
  vi.resetModules()
  const { refreshMiddleware } = await import('../client')
  return (path: string) =>
    refreshMiddleware.onResponse!({
      ...middlewareParams(new Request(`http://localhost/api/v1${path}`)),
      response: new Response('unauthorized', { status: 401 }),
    }) as Promise<Response>
}

function flushAsync() {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe('refresh across tabs', () => {
  let originalFetch: typeof globalThis.fetch

  beforeEach(() => {
    originalFetch = globalThis.fetch
  })

  afterEach(() => {
    vi.useRealTimers()
    globalThis.fetch = originalFetch
    Reflect.deleteProperty(navigator, 'locks')
    vi.restoreAllMocks()
    // The last simulated tab's client captured the fake fetch; later imports get a fresh one.
    vi.resetModules()
  })

  function installLocks() {
    const locks = new QueueingLockManager()
    Object.defineProperty(navigator, 'locks', { value: locks, configurable: true })
    return locks
  }

  it('lets one tab refresh while another waits, then reuses its tokens', async () => {
    const locks = installLocks()
    const requestSpy = vi.spyOn(locks, 'request')
    const backend = sharedBackend()
    globalThis.fetch = backend.fetchMock

    const tabA = await openTab()
    const tabB = await openTab()

    const resultA = tabA('/cves')
    const resultB = tabB('/watchlists')
    await flushAsync()

    // Tab A holds the lock and is refreshing; tab B has not sent anything yet.
    expect(locks.held.has('cvert-ops-refresh')).toBe(true)
    expect(backend.calls.filter((c) => c === '/api/v1/auth/refresh')).toHaveLength(1)
    expect(backend.calls).not.toContain('/api/v1/watchlists')

    backend.releaseRefresh()
    expect((await resultA).status).toBe(200)
    expect((await resultB).status).toBe(200)

    // Each tab took the lock and probed once; tab B found the session valid after
    // waiting and did not refresh again.
    expect(requestSpy).toHaveBeenCalledTimes(2)
    expect(backend.calls.filter((c) => c === '/api/v1/auth/me')).toHaveLength(2)
    expect(backend.calls.filter((c) => c === '/api/v1/auth/refresh')).toHaveLength(1)
    expect(locks.held.size).toBe(0)
  })

  it('refreshes inside the lock when no other tab has refreshed', async () => {
    installLocks()
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tab = await openTab()
    const result = await tab('/cves')

    expect(result.status).toBe(200)
    expect(backend.calls).toEqual(['/api/v1/auth/me', '/api/v1/auth/refresh', '/api/v1/cves'])
  })

  it('coalesces several 401s in one tab into one lock request', async () => {
    const locks = installLocks()
    const requestSpy = vi.spyOn(locks, 'request')
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tab = await openTab()
    const results = await Promise.all([tab('/cves'), tab('/watchlists'), tab('/alerts')])

    expect(results.map((r) => r.status)).toEqual([200, 200, 200])
    expect(requestSpy).toHaveBeenCalledTimes(1)
    expect(backend.calls.filter((c) => c === '/api/v1/auth/refresh')).toHaveLength(1)
  })

  it('passes the lock on after a failed refresh, and the failing tab can try again', async () => {
    const locks = installLocks()
    const requestSpy = vi.spyOn(locks, 'request')
    const backend = sharedBackend({ refreshFailures: 1 })
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tabA = await openTab()
    const tabB = await openTab()

    // Tab A's refresh fails; tab B, waiting, still finds the session rejected and refreshes.
    const [resultA, resultB] = await Promise.all([tabA('/cves'), tabB('/watchlists')])
    expect(resultA.status).toBe(401)
    expect(resultB.status).toBe(200)
    expect(backend.calls.filter((c) => c === '/api/v1/auth/refresh')).toHaveLength(2)

    // Tab A's failed refresh is not cached: its next 401 takes the lock again.
    expect((await tabA('/alerts')).status).toBe(200)
    expect(requestSpy).toHaveBeenCalledTimes(3)
    expect(locks.held.size).toBe(0)
  })

  it('gives up a stalled probe and refresh, so a waiting tab gets the lock', async () => {
    vi.useFakeTimers()
    const locks = installLocks()
    // Tab A's probe and refresh never answer; everything after them does.
    const backend = sharedBackend({ stalledCalls: 2 })
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tabA = await openTab()
    const tabB = await openTab()
    const resultA = tabA('/cves')
    const resultB = tabB('/watchlists')

    await vi.advanceTimersByTimeAsync(14_999)
    expect(backend.calls).toEqual(['/api/v1/auth/me'])

    await vi.advanceTimersByTimeAsync(15_001)
    expect((await resultA).status).toBe(401)
    expect((await resultB).status).toBe(200)
    expect(backend.calls).toEqual([
      '/api/v1/auth/me',
      '/api/v1/auth/refresh',
      '/api/v1/auth/me',
      '/api/v1/auth/refresh',
      '/api/v1/watchlists',
    ])
    expect(locks.held.size).toBe(0)
  })

  it('stops waiting for a holder that never releases the lock, without refreshing unlocked', async () => {
    vi.useFakeTimers()
    const locks = installLocks()
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    // Another tab took the lock and was suspended before its requests could time out.
    void locks.request('cvert-ops-refresh', {}, () => new Promise<never>(() => {}))

    const tab = await openTab()
    let settled = false
    const result = tab('/cves').finally(() => {
      settled = true
    })

    await vi.advanceTimersByTimeAsync(44_999)
    expect(settled).toBe(false)

    await vi.advanceTimersByTimeAsync(1)
    expect((await result).status).toBe(401)
    // One read-only probe after giving up the wait; no refresh alongside the holder.
    expect(backend.calls).toEqual(['/api/v1/auth/me'])
  })

  it('uses a refresh that another tab finished while this tab waited too long', async () => {
    vi.useFakeTimers()
    const locks = installLocks()
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    // Another tab refreshed under the lock, then stopped before releasing it.
    void locks.request('cvert-ops-refresh', {}, async () => {
      await fetch('/api/v1/auth/refresh', { method: 'POST' })
      return new Promise<never>(() => {})
    })

    const tab = await openTab()
    const result = tab('/cves')
    await vi.advanceTimersByTimeAsync(45_000)

    expect((await result).status).toBe(200)
    expect(backend.calls).toEqual(['/api/v1/auth/refresh', '/api/v1/auth/me', '/api/v1/cves'])
  })

  it('gives up a stalled refresh after 15 seconds when the browser has no Web Locks API', async () => {
    vi.useFakeTimers()
    const backend = sharedBackend({ stalledCalls: 1 })
    globalThis.fetch = backend.fetchMock

    const tab = await openTab()
    let settled = false
    const result = tab('/cves').finally(() => {
      settled = true
    })

    await vi.advanceTimersByTimeAsync(14_999)
    expect(settled).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect((await result).status).toBe(401)
    expect(backend.calls).toEqual(['/api/v1/auth/refresh'])
  })

  it('refreshes without the lock when the lock manager refuses the request', async () => {
    const locks = installLocks()
    vi.spyOn(locks, 'request').mockRejectedValue(new DOMException('denied', 'SecurityError'))
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tab = await openTab()
    const result = await tab('/cves')

    expect(result.status).toBe(200)
    expect(backend.calls).toEqual(['/api/v1/auth/refresh', '/api/v1/cves'])
  })

  it('refreshes without the lock when the browser has no Web Locks API', async () => {
    const backend = sharedBackend()
    backend.releaseRefresh()
    globalThis.fetch = backend.fetchMock

    const tab = await openTab()
    const result = await tab('/cves')

    expect(result.status).toBe(200)
    expect(backend.calls).toEqual(['/api/v1/auth/refresh', '/api/v1/cves'])
  })
})

describe('password-change-required middleware', () => {
  afterEach(async () => {
    const { setPasswordChangeRequiredHandler } = await import('../client')
    setPasswordChangeRequiredHandler(null)
  })

  function problemResponse(status: number, type: string) {
    return new Response(JSON.stringify({ type, status, detail: 'x' }), {
      status,
      headers: { 'Content-Type': 'application/problem+json' },
    })
  }

  it('calls the registered handler on a 403 password_change_required problem', async () => {
    const { passwordChangeRequiredMiddleware, setPasswordChangeRequiredHandler } = await import('../client')
    const handler = vi.fn<() => void>()
    setPasswordChangeRequiredHandler(handler)

    const result = (await passwordChangeRequiredMiddleware.onResponse!({
      ...middlewareParams(new Request('http://localhost/api/v1/cves')),
      response: problemResponse(403, 'password_change_required'),
    })) as Response

    expect(handler).toHaveBeenCalledTimes(1)
    // The caller can still read the problem body.
    expect(await result.json()).toMatchObject({ type: 'password_change_required' })
  })

  it('ignores other 403 problems', async () => {
    const { passwordChangeRequiredMiddleware, setPasswordChangeRequiredHandler } = await import('../client')
    const handler = vi.fn<() => void>()
    setPasswordChangeRequiredHandler(handler)

    await passwordChangeRequiredMiddleware.onResponse!({
      ...middlewareParams(new Request('http://localhost/api/v1/cves')),
      response: problemResponse(403, 'urn:cvert:error:tier-limit'),
    })

    expect(handler).not.toHaveBeenCalled()
  })
})

describe('org-access middleware', () => {
  const orgID = '11111111-2222-3333-4444-555555555555'
  let originalFetch: typeof globalThis.fetch

  beforeEach(() => {
    originalFetch = globalThis.fetch
  })

  afterEach(async () => {
    globalThis.fetch = originalFetch
    const { setOrgAccessHandler } = await import('../client')
    setOrgAccessHandler(null)
    vi.restoreAllMocks()
  })

  function problemResponse(status: number, type: string) {
    return new Response(JSON.stringify({ type, status, detail: 'x' }), {
      status,
      headers: { 'Content-Type': 'application/problem+json' },
    })
  }

  it('reports the org suspended on a 403 org_suspended problem', async () => {
    const { setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)

    const finish = await startRequest('suspended-403', `http://localhost/api/v1/orgs/${orgID}/watchlists`)
    const result = (await finish(problemResponse(403, 'urn:cvert:error:org_suspended'))) as Response

    expect(handler).toHaveBeenCalledWith(orgID, true)
    expect(await result.json()).toMatchObject({ type: 'urn:cvert:error:org_suspended' })
  })

  it('reports the org not suspended on a successful org-scoped response', async () => {
    const { setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)

    const finish = await startRequest('success-200', `http://localhost/api/v1/orgs/${orgID}`)
    await finish(new Response('{}', { status: 200 }))

    expect(handler).toHaveBeenCalledWith(orgID, false)
  })

  it('reports nothing for other 403 problems or routes outside an org', async () => {
    const { setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)

    const finishOrg = await startRequest('tier-403', `http://localhost/api/v1/orgs/${orgID}/watchlists`)
    await finishOrg(problemResponse(403, 'urn:cvert:error:tier-limit'))
    const finishOutside = await startRequest('outside-org', 'http://localhost/api/v1/cves')
    await finishOutside(new Response('{}', { status: 200 }))

    expect(handler).not.toHaveBeenCalled()
  })

  // Runs a request through the middleware: onRequest when it starts, onResponse when it ends.
  async function startRequest(id: string, url: string) {
    const { orgAccessMiddleware } = await import('../client')
    const request = new Request(url)
    const params = { ...middlewareParams(request), id }
    await orgAccessMiddleware.onRequest!(params)
    return (response: Response) => orgAccessMiddleware.onResponse!({ ...params, response })
  }

  it('ignores a response to a request that started before one already reported', async () => {
    const { setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)
    const url = `http://localhost/api/v1/orgs/${orgID}/watchlists`

    const finishOlder = await startRequest('older', url)
    const finishNewer = await startRequest('newer', url)
    await finishNewer(problemResponse(403, 'urn:cvert:error:org_suspended'))
    await finishOlder(new Response('{}', { status: 200 }))

    expect(handler.mock.calls).toEqual([[orgID, true]])
  })

  it('ignores responses to requests that started before the app changed the suspension itself', async () => {
    const { setOrgAccessHandler, noteOrgSuspensionChanged } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)
    const url = `http://localhost/api/v1/orgs/${orgID}/watchlists`

    const finishInFlight = await startRequest('in-flight', url)
    noteOrgSuspensionChanged(orgID)
    await finishInFlight(new Response('{}', { status: 200 }))
    expect(handler).not.toHaveBeenCalled()

    const finishLater = await startRequest('later', url)
    await finishLater(new Response('{}', { status: 200 }))
    expect(handler.mock.calls).toEqual([[orgID, false]])
  })

  it('sees the suspension when it answers the retry after a token refresh', async () => {
    const { default: client, setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)
    // The refresh and the retried request go through the global fetch.
    const globalFetch = vi.fn<typeof fetch>()
    globalFetch.mockResolvedValueOnce(new Response('', { status: 200 }))
    globalFetch.mockResolvedValueOnce(problemResponse(403, 'urn:cvert:error:org_suspended'))
    globalThis.fetch = globalFetch
    const firstFetch = vi.fn<typeof fetch>(() => Promise.resolve(new Response('unauthorized', { status: 401 })))

    const { response } = await client.GET('/orgs/{org_id}/watchlists', {
      baseUrl: 'http://localhost/api/v1',
      fetch: firstFetch,
      params: { path: { org_id: orgID } },
    })

    expect(response.status).toBe(403)
    expect(handler).toHaveBeenCalledWith(orgID, true)
  })
})

describe('network error handling', () => {
  // Node's Request rejects the client's relative base URL, so tests pass an absolute one.
  const baseUrl = 'http://localhost/api/v1'
  const failedFetch = vi.fn<typeof fetch>(() => Promise.reject(new TypeError('Failed to fetch')))

  it('returns a 503 problem response instead of rejecting when a GET fails to send', async () => {
    const { default: client } = await import('../client')

    const { data, error, response } = await client.GET('/cves', { baseUrl, fetch: failedFetch })

    expect(data).toBeUndefined()
    expect(response.status).toBe(503)
    expect(error).toMatchObject({
      status: 503,
      title: 'Network Error',
      detail: 'Could not reach the server. Check your connection and try again.',
    })
  })

  it('returns a 503 problem response instead of rejecting when a POST fails to send', async () => {
    const { default: client } = await import('../client')

    const { error, response } = await client.POST('/auth/logout', { baseUrl, fetch: failedFetch })

    expect(response.status).toBe(503)
    expect(error).toMatchObject({ status: 503, title: 'Network Error' })
  })

  it('lets the org-access middleware forget a request that failed to send', async () => {
    const { default: client, orgAccessMiddleware } = await import('../client')
    const onError = vi.spyOn(orgAccessMiddleware, 'onError')
    const orgID = '11111111-2222-3333-4444-555555555555'

    const { response } = await client.GET('/orgs/{org_id}/watchlists', {
      baseUrl,
      fetch: failedFetch,
      params: { path: { org_id: orgID } },
    })

    expect(response.status).toBe(503)
    expect(onError).toHaveBeenCalledOnce()
    onError.mockRestore()
  })

  it('still rejects when the request was aborted by the caller', async () => {
    const { default: client } = await import('../client')
    const controller = new AbortController()
    controller.abort()
    const abortingFetch = vi.fn<typeof fetch>(() =>
      Promise.reject(new DOMException('The operation was aborted.', 'AbortError')),
    )

    await expect(
      client.GET('/cves', { baseUrl, fetch: abortingFetch, signal: controller.signal }),
    ).rejects.toThrow('The operation was aborted.')
  })
})
