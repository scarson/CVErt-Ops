// ABOUTME: Tests for the API client configuration.
// ABOUTME: Verifies CSRF header injection, 401 refresh interceptor, and network-failure handling.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { MergedOptions } from 'openapi-fetch'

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

  it('returns original 401 response when refresh fails', async () => {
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
    const { orgAccessMiddleware, setOrgAccessHandler } = await import('../client')
    const handler = vi.fn<(orgId: string, suspended: boolean) => void>()
    setOrgAccessHandler(handler)

    await orgAccessMiddleware.onResponse!({
      ...middlewareParams(new Request(`http://localhost/api/v1/orgs/${orgID}/watchlists`)),
      response: problemResponse(403, 'urn:cvert:error:tier-limit'),
    })
    await orgAccessMiddleware.onResponse!({
      ...middlewareParams(new Request('http://localhost/api/v1/cves')),
      response: new Response('{}', { status: 200 }),
    })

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
