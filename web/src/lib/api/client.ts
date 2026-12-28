// ABOUTME: Typed API client for the CVErt Ops backend.
// ABOUTME: Auto-configured with CSRF header, 401 refresh, forced-password-change, rate-limit and network-failure handling.

import createClient, { type Middleware } from 'openapi-fetch'
import type { paths } from './schema'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_PASSWORD_CHANGE_REQUIRED, problemType } from './problems'
import { rateLimitMiddleware } from './rateLimit'
import { networkErrorResponse, problemResponse, send, sendAgain } from './transport'

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

// Adds X-Requested-By header to state-changing requests.
// Required by the backend's csrfProtect middleware for cookie-authenticated requests.
export const csrfMiddleware: Middleware = {
  async onRequest({ request }) {
    if (!SAFE_METHODS.has(request.method.toUpperCase())) {
      request.headers.set('X-Requested-By', 'CVErt-Ops')
    }
    return request
  },
}

// Bounds the refresh and the check of the session. A stalled request in the tab that
// holds the cross-tab refresh lock does not keep the other tabs from refreshing for long.
// A refresh whose answer is lost can still be repeated: the server takes a refresh token
// for stolen when it comes again more than 30 seconds after its use (PLAN.md §7.1).
const REFRESH_REQUEST_TIMEOUT_MS = 15_000

// Bounds the total wait for the cross-tab refresh lock, across every holder queued
// ahead of this tab. It exceeds the longest time one working holder keeps the lock
// (two requests of REFRESH_REQUEST_TIMEOUT_MS), so it ends a wait behind a holder
// whose timers are not running, such as a suspended tab, and can also end a wait
// behind several slow holders.
const LOCK_WAIT_TIMEOUT_MS = 45_000

// Sends a request and reports whether it succeeded. It bypasses the client, so a 401
// here does not re-enter the refresh middleware.
async function requestSucceeds(url: string, init: RequestInit): Promise<boolean> {
  try {
    return (await send(url, { ...init, credentials: 'include' }, REFRESH_REQUEST_TIMEOUT_MS)).ok
  } catch {
    return false
  }
}

function refreshTokens(): Promise<boolean> {
  return requestSucceeds('/api/v1/auth/refresh', {
    method: 'POST',
    headers: { 'X-Requested-By': 'CVErt-Ops' },
  })
}

// Reports whether the server accepts the current access cookie.
function sessionIsValid(): Promise<boolean> {
  return requestSucceeds('/api/v1/auth/me', {})
}

const REFRESH_LOCK = 'cvert-ops-refresh'

// Serializes refresh across the tabs of one browser, which share one cookie jar.
// A tab that waited for the lock may find that another tab has already refreshed,
// so it checks the session first and refreshes only if that still fails. Without
// the Web Locks API, tabs refresh concurrently and rely on the server's grace
// window (PLAN.md §7.1, refresh token rotation and reuse detection).
//
// The lock callback never rejects. A wait that outlasts LOCK_WAIT_TIMEOUT_MS
// rejects with AbortError; the tab then only checks the session, which another
// tab may have refreshed meanwhile, and does not refresh alongside a holder that
// may still be refreshing. Any other rejection means the
// lock manager refused the request (for example a SecurityError in an opaque
// origin), and the tab refreshes without it.
async function refreshAcrossTabs(): Promise<boolean> {
  if (!('locks' in navigator)) {
    return refreshTokens()
  }
  const wait = new AbortController()
  const timer = setTimeout(() => wait.abort(), LOCK_WAIT_TIMEOUT_MS)
  try {
    return await navigator.locks.request(REFRESH_LOCK, { signal: wait.signal }, async () => {
      clearTimeout(timer)
      return (await sessionIsValid()) || refreshTokens()
    })
  } catch {
    return wait.signal.aborted ? sessionIsValid() : refreshTokens()
  } finally {
    clearTimeout(timer)
  }
}

// Prevents multiple concurrent refresh calls when several API requests
// receive 401 simultaneously.
let refreshPromise: Promise<boolean> | null = null

function coalescedRefresh(): Promise<boolean> {
  if (!refreshPromise) {
    refreshPromise = refreshAcrossTabs().finally(() => {
      refreshPromise = null
    })
  }
  return refreshPromise
}

// Endpoints whose 401 a token refresh cannot fix: sign-in, sign-out, the refresh
// call itself, and the steps of a pending (pre-session) sign-in.
const NO_REFRESH_PATHS = [
  '/auth/login',
  '/auth/refresh',
  '/auth/logout',
  '/auth/register',
  '/auth/forgot-password',
  '/auth/reset-password',
  '/auth/verify-email',
  '/auth/mfa/challenge',
  '/auth/mfa/verify',
  '/auth/sign-in-state',
]

function skipsRefresh(url: string): boolean {
  const path = new URL(url, 'http://localhost').pathname
  return NO_REFRESH_PATHS.some((p) => path.endsWith(p))
}

// Reads the problem "type" from a response without consuming its body.
async function responseProblemType(response: Response): Promise<string | undefined> {
  try {
    const body: unknown = await response.clone().json()
    return problemType(body)
  } catch {
    return undefined
  }
}

// Unsent copies of requests in flight, made before the first fetch reads the body,
// so a request with a body can be sent again after a refresh. Keyed weakly by the
// request object, so a copy goes away with its request even when this middleware's
// onResponse does not run (a response handler registered after it throws).
const retryCopies = new WeakMap<Request, Request>()

// The page stays as it is when a session ends, so that nothing typed there is lost. A reload leads
// to the login page and back, and a sign-in in another tab serves this one too.
const SESSION_NOT_RENEWED =
  'Your session has ended or could not be renewed. Reload the page to sign in again. ' +
  'To keep what you entered here, sign in in another tab instead, then try again.'

// Attempts token refresh on 401 responses, then retries the original request.
// A 401 that a refresh cannot repair says what to do, in place of the server's "unauthorized".
// A typed 401 (wrong code, wrong password, expired sign-in step) is an answer
// about the request, not an expired access token, so it is passed through.
export const refreshMiddleware: Middleware = {
  onRequest({ request }) {
    retryCopies.set(request, request.clone())
    return undefined
  },
  async onResponse({ request, response }) {
    const retryCopy = retryCopies.get(request)
    retryCopies.delete(request)
    if (response.status !== 401) {
      return response
    }

    if (skipsRefresh(request.url) || (await responseProblemType(response)) !== undefined) {
      return response
    }

    const success = await coalescedRefresh()

    if (!success) {
      return problemResponse(401, 'Unauthorized', SESSION_NOT_RENEWED)
    }

    // Retry the original request with fresh cookies. The first fetch consumed the
    // request's body, so the retry sends the copy made in onRequest. A request that
    // did not pass through onRequest (a direct call) has no copy and is cloned here,
    // which works only for a request without a body.
    return sendAgain(retryCopy ?? request.clone())
  },
}

let passwordChangeRequiredHandler: (() => void) | null = null

// Registers the app's response to a session that must change its password
// (the backend answers every other request with 403 password_change_required).
export function setPasswordChangeRequiredHandler(handler: (() => void) | null) {
  passwordChangeRequiredHandler = handler
}

export const passwordChangeRequiredMiddleware: Middleware = {
  async onResponse({ response }) {
    if (
      response.status === 403 &&
      passwordChangeRequiredHandler &&
      (await responseProblemType(response)) === PROBLEM_PASSWORD_CHANGE_REQUIRED
    ) {
      passwordChangeRequiredHandler()
    }
    return response
  },
}

let orgAccessHandler: ((orgId: string, suspended: boolean) => void) | null = null

// Registers the app's record of an org's suspension, updated from each org-scoped
// response: the session's memberships were loaded at sign-in, and a site admin can
// suspend or unsuspend the org after that.
export function setOrgAccessHandler(handler: ((orgId: string, suspended: boolean) => void) | null) {
  orgAccessHandler = handler
}

// The org ID in an /api/v1/orgs/{org_id}/... request path.
const ORG_PATH = /\/api\/v1\/orgs\/([0-9a-f-]{36})(?:\/|$)/i

// Requests are numbered as they start. Per org, only a response to a request that
// started after the last one reported (or after the app's own change, see
// noteOrgSuspensionChanged) is reported, so a slow older response cannot undo a newer one.
let requestCount = 0
const requestNumbers = new Map<string, number>()
const lastReported = new Map<string, number>()

// Records that the app changed the org's suspension itself (a site admin's toggle):
// responses to requests already in flight no longer describe it.
export function noteOrgSuspensionChanged(orgId: string) {
  lastReported.set(orgId, requestCount)
}

function orgIdOf(request: Request): string | undefined {
  return ORG_PATH.exec(new URL(request.url, 'http://localhost').pathname)?.[1]
}

// Reports each org-scoped response to the org-access handler: a 403 org_suspended
// means the org is suspended, and any success means it is not.
export const orgAccessMiddleware: Middleware = {
  onRequest({ request, id }) {
    if (orgIdOf(request)) {
      requestNumbers.set(id, ++requestCount)
    }
    return undefined
  },
  async onResponse({ request, response, id }) {
    const orgId = orgIdOf(request)
    const number = requestNumbers.get(id)
    requestNumbers.delete(id)
    if (!orgAccessHandler || !orgId || number === undefined) return response
    if (number <= (lastReported.get(orgId) ?? 0)) return response
    let suspended: boolean
    if (response.ok) {
      suspended = false
    } else if (response.status === 403 && (await responseProblemType(response)) === PROBLEM_ORG_SUSPENDED) {
      suspended = true
    } else {
      return response
    }
    lastReported.set(orgId, number)
    orgAccessHandler(orgId, suspended)
    return response
  },
  onError({ id }) {
    requestNumbers.delete(id)
  },
}

// Converts fetch rejections (server unreachable, offline, DNS failure) into a
// 503 problem response. Requests aborted by the caller still reject.
export const networkErrorMiddleware: Middleware = {
  onError({ request }) {
    if (request.signal.aborted) {
      return
    }
    return networkErrorResponse()
  },
}

const client = createClient<paths>({
  baseUrl: '/api/v1',
  credentials: 'include',
  fetch: send,
})

// Error middleware runs in reverse order of registration and stops at the first
// one that returns a response. The network-error middleware returns one for every
// request that was not aborted, so it is registered first and runs last, after the
// org-access middleware has forgotten the failed request.
client.use(networkErrorMiddleware)
// Request middleware runs in order of registration. The refresh middleware keeps a
// copy of the request it sees for the retry, so middleware that changes requests
// (the CSRF header) is registered before it.
client.use(csrfMiddleware)
// Response middleware runs in reverse order of registration, so the org-access
// middleware, registered before the refresh middleware, sees the retried response.
client.use(orgAccessMiddleware)
// Between the two, so that a request refused for its rate only after a token refresh
// waits too, and the org-access middleware sees the answer after the wait.
client.use(rateLimitMiddleware)
client.use(refreshMiddleware)
client.use(passwordChangeRequiredMiddleware)

export default client
