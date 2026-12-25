// ABOUTME: Tests what the API client does when the server is slow or refuses a request for its rate.
// ABOUTME: Covers the time limit of every request, the wait a user is told, and the one repeat of a refused GET.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { isUnconfirmed, PROBLEM_RATE_LIMITED } from '../problems'

const baseUrl = 'http://localhost/api/v1'
const ORG = '11111111-2222-3333-4444-555555555555'
const fetchMock = vi.fn<(request: Request, init?: RequestInit) => Promise<Response>>()
const originalFetch = globalThis.fetch

// Imports a fresh copy, so that no test inherits the waits of another.
async function openClient() {
  vi.resetModules()
  const client = (await import('../client')).default
  return {
    get: (signal?: AbortSignal) => client.GET('/cves', { baseUrl, signal }),
    getInOrg: () => client.GET('/orgs/{org_id}/watchlists', { baseUrl, params: { path: { org_id: ORG } } }),
    post: () => client.POST('/auth/logout', { baseUrl }),
  }
}

const jsonResponse = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
const page = () => jsonResponse({ items: [] })

function refused(retryAfter?: string, detail = 'rate limit exceeded', type = PROBLEM_RATE_LIMITED) {
  return jsonResponse({ type, title: 'Too Many Requests', status: 429, detail }, 429, {
    'Content-Type': 'application/problem+json',
    ...(retryAfter === undefined ? {} : { 'Retry-After': retryAfter }),
  })
}

const detailOf = (error: unknown) => (error as { detail?: string }).detail

// A fetch that never answers, and rejects like a browser's when it is aborted.
const silent = (_request: Request, init?: RequestInit) =>
  new Promise<Response>((_, reject) => {
    init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
  })

function track(promise: Promise<unknown>) {
  const state = { settled: false }
  promise.then(
    () => (state.settled = true),
    () => (state.settled = true),
  )
  return state
}

beforeEach(() => {
  vi.useFakeTimers()
  fetchMock.mockReset()
  globalThis.fetch = fetchMock as unknown as typeof fetch
})

afterEach(() => {
  vi.useRealTimers()
  globalThis.fetch = originalFetch
  vi.resetModules()
})

describe('time limit', () => {
  it.each(['get', 'post'] as const)('ends a %s without an answer after a minute, as an unconfirmed failure', async (method) => {
    fetchMock.mockImplementation(silent)
    const client = await openClient()
    const request = method === 'get' ? client.get() : client.post()
    const state = track(request)
    await vi.advanceTimersByTimeAsync(59_999)
    expect(state.settled).toBe(false)
    await vi.advanceTimersByTimeAsync(1)

    const { data, error, response } = await request
    expect(data).toBeUndefined()
    expect(isUnconfirmed(response)).toBe(true)
    expect(detailOf(error)).toBe('No answer came back from the server in time. Please try again.')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('ends an answer that starts and does not go on', async () => {
    let init: RequestInit | undefined
    fetchMock.mockImplementation(async (_request, options) => {
      init = options
      const body = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"items":'))
          init!.signal!.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')))
        },
      })
      return new Response(body, { headers: { 'Content-Type': 'application/json' } })
    })
    const request = (await openClient()).get()
    await vi.advanceTimersByTimeAsync(60_000)
    expect((await request).response.status).toBe(504)
  })

  it('reports an answer that breaks off as a lost connection', async () => {
    fetchMock.mockImplementation(async () => {
      const body = new ReadableStream({ start: (controller) => controller.error(new TypeError('network error')) })
      return new Response(body, { headers: { 'Content-Type': 'application/json' } })
    })
    const { response, error } = await (await openClient()).post()
    expect(isUnconfirmed(response)).toBe(true)
    expect(detailOf(error)).toBe('Could not reach the server. Check your connection and try again.')
  })

  it('also ends the repeat of a request after a token refresh', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 401 }))
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }))
    fetchMock.mockImplementation(silent)
    const request = (await openClient()).get()
    await vi.advanceTimersByTimeAsync(60_000)
    expect((await request).response.status).toBe(504)
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  it('leaves no timer behind once the answer is there', async () => {
    fetchMock.mockImplementation(async () => page())
    const { data } = await (await openClient()).get()
    expect(data).toEqual({ items: [] })
    expect(vi.getTimerCount()).toBe(0)
  })

  it('sends a token refresh as a POST with the header against forged requests', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 401 }))
    fetchMock.mockImplementation(async () => page())
    await (await openClient()).get()
    expect(fetchMock.mock.calls[1]).toEqual([
      '/api/v1/auth/refresh',
      expect.objectContaining({ method: 'POST', headers: { 'X-Requested-By': 'CVErt-Ops' }, credentials: 'include' }),
    ])
  })

  it.each([
    ['is refreshed', 1],
    ['was refreshed and the request is sent again', 2],
  ])('lets the caller abort while the session %s', async (_when, answered) => {
    const caller = new AbortController()
    fetchMock.mockImplementation((request, init) => {
      if (fetchMock.mock.calls.length === 1) return Promise.resolve(new Response('', { status: 401 }))
      if (fetchMock.mock.calls.length === answered + 1) caller.abort()
      if (init?.signal?.aborted) return Promise.reject(new DOMException('aborted', 'AbortError'))
      return Promise.resolve(page())
    })
    const failure = (await openClient()).get(caller.signal).catch((err: unknown) => err)
    expect(await failure).toMatchObject({ name: 'AbortError' })
    expect(fetchMock.mock.calls.at(-1)![1]!.signal!.aborted).toBe(true)
  })

  it('passes on the caller’s abort, which still rejects', async () => {
    fetchMock.mockImplementation(silent)
    const caller = new AbortController()
    const request = (await openClient()).get(caller.signal)
    const failure = request.catch((err: unknown) => err)
    await vi.advanceTimersByTimeAsync(10)
    caller.abort()
    expect(await failure).toMatchObject({ name: 'AbortError' })
    expect(vi.getTimerCount()).toBe(0)
  })
})

describe('the wait a refusal names', () => {
  it.each([
    ['1', 'Too many requests. Try again in 1 second.'],
    ['59', 'Too many requests. Try again in 59 seconds.'],
    ['60', 'Too many requests. Try again in 1 minute.'],
    ['61', 'Too many requests. Try again in 2 minutes.'],
    ['3600', 'Too many requests. Try again in 1 hour.'],
    ['3601', 'Too many requests. Try again in 2 hours.'],
  ])('is told in plain words for %s seconds', async (retryAfter, text) => {
    fetchMock.mockImplementation(async () => refused(retryAfter))
    const { error, response } = await (await openClient()).post()
    expect(detailOf(error)).toBe(text)
    expect(error).toMatchObject({ type: PROBLEM_RATE_LIMITED, status: 429 })
    expect(response.headers.get('Retry-After')).toBe(retryAfter)
  })

  it.each([
    ['rate limit exceeded; retry after 60 seconds', 'Too many requests. Try again in 15 minutes.'],
    ['too many email OTP requests — try again later', 'Too many email OTP requests. Try again in 15 minutes.'],
    ['too many verification requests, please try again later', 'Too many verification requests. Try again in 15 minutes.'],
    [
      'hourly limit on invitation emails reached, try again later',
      'Hourly limit on invitation emails reached. Try again in 15 minutes.',
    ],
    [
      'account temporarily locked due to too many failed login attempts',
      'Account temporarily locked due to too many failed login attempts. Try again in 15 minutes.',
    ],
    ['', 'Too many requests. Try again in 15 minutes.'],
  ])('follows the reason the server gives: %s', async (detail, text) => {
    fetchMock.mockImplementation(async () => refused('900', detail, 'about:blank'))
    expect(detailOf((await (await openClient()).post()).error)).toBe(text)
  })

  it('is told also when a proxy refuses without a problem', async () => {
    fetchMock.mockImplementation(async () => new Response('slow down', { status: 429, headers: { 'Retry-After': '30' } }))
    expect(detailOf((await (await openClient()).post()).error)).toBe('Too many requests. Try again in 30 seconds.')
  })

  it.each([undefined, 'Wed, 21 Oct 2026 07:28:00 GMT', '-1', '1.5', '99999999999'])(
    'leaves the text of the server when Retry-After is %s',
    async (retryAfter) => {
      fetchMock.mockImplementation(async () => refused(retryAfter))
      expect(detailOf((await (await openClient()).get()).error)).toBe('rate limit exceeded')
      expect(fetchMock).toHaveBeenCalledTimes(1)
    },
  )
})

describe('a refused GET', () => {
  it('is sent once more after the wait, and its answer counts', async () => {
    fetchMock.mockImplementationOnce(async () => refused('2'))
    fetchMock.mockImplementation(async () => page())
    const request = (await openClient()).getInOrg()
    await vi.advanceTimersByTimeAsync(1_999)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect((await request).data).toEqual({ items: [] })
    expect(fetchMock.mock.calls[1]![0].url).toBe(`${baseUrl}/orgs/${ORG}/watchlists`)
  })

  it('waits also when it is refused only after a token refresh', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 401 }))
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }))
    fetchMock.mockImplementationOnce(async () => refused('1'))
    fetchMock.mockImplementation(async () => page())
    const request = (await openClient()).get()
    await vi.advanceTimersByTimeAsync(1_000)
    expect((await request).data).toEqual({ items: [] })
    expect(fetchMock).toHaveBeenCalledTimes(4)
  })

  it('is not sent a third time', async () => {
    fetchMock.mockImplementation(async () => refused('1'))
    const request = (await openClient()).get()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(detailOf((await request).error)).toBe('Too many requests. Try again in 1 second.')
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('is not sent again when the wait is long', async () => {
    fetchMock.mockImplementation(async () => refused('6'))
    expect(detailOf((await (await openClient()).get()).error)).toBe('Too many requests. Try again in 6 seconds.')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('reports a lost connection of the second request', async () => {
    fetchMock.mockImplementationOnce(async () => refused('1'))
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))
    const request = (await openClient()).get()
    await vi.advanceTimersByTimeAsync(1_000)
    expect((await request).response.status).toBe(503)
  })

  it('stops waiting when the caller aborts', async () => {
    fetchMock.mockImplementation(async () => refused('5'))
    const caller = new AbortController()
    const request = (await openClient()).get(caller.signal)
    const failure = request.catch((err: unknown) => err)
    await vi.advanceTimersByTimeAsync(1_000)
    caller.abort()
    expect(await failure).toMatchObject({ name: 'AbortError' })
    expect(vi.getTimerCount()).toBe(0)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  // The server has room for one more request each Retry-After seconds, not for all at once.
  it('waits its turn when many are refused at once, and the rest are not sent again', async () => {
    const start = Date.now()
    const repeats: number[] = []
    let first = 12
    fetchMock.mockImplementation(async () => {
      if (first-- > 0) return refused('1')
      repeats.push(Date.now() - start)
      return page()
    })
    const client = await openClient()
    const requests = Array.from({ length: 12 }, () => client.get())
    await vi.advanceTimersByTimeAsync(60_000)
    const answers = await Promise.all(requests)
    expect(repeats).toEqual([1000, 2000, 3000, 4000, 5000])
    expect(answers.filter(({ response }) => response.status === 429)).toHaveLength(7)
  })
})

it('a refused write is never sent again', async () => {
  fetchMock.mockImplementation(async () => refused('1'))
  const { response } = await (await openClient()).post()
  await vi.advanceTimersByTimeAsync(60_000)
  expect(response.status).toBe(429)
  expect(fetchMock).toHaveBeenCalledTimes(1)
})
