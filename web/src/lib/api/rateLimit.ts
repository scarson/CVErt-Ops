// ABOUTME: Client middleware for requests refused with 429: says in plain words how long to wait.
// ABOUTME: Sends a refused GET once more when the wait is short; never a write.

import type { Middleware } from 'openapi-fetch'
import { problemType, PROBLEM_RATE_LIMITED, retryAfterSeconds } from './problems'
import { sendAgain } from './transport'

// The longest a GET waits before it is sent again. The page shows its loading state meanwhile.
const MAX_WAIT_MS = 5_000

// When the last GET that waits is sent again.
let lastTurn = 0

/**
 * Takes the next turn to send a refused GET again, or null if that is too far off. The server has
 * room for one more request each `seconds`, for all requests of the organization, so the turns are
 * that far apart: of many requests refused at once a few are sent again, one after the other, and
 * the others are not.
 */
function takeTurn(seconds: number): number | null {
  const now = Date.now()
  const turn = Math.max(now, lastTurn) + seconds * 1000
  if (turn - now > MAX_WAIT_MS) return null
  lastTurn = turn
  return turn - now
}

// Resolves after the time, or rejects as soon as the caller aborts.
function wait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

function inWords(seconds: number): string {
  const [count, unit] =
    seconds < 60
      ? [seconds, 'second']
      : seconds < 3600
        ? [Math.ceil(seconds / 60), 'minute']
        : [Math.ceil(seconds / 3600), 'hour']
  return `${count} ${unit}${count === 1 ? '' : 's'}`
}

// Some reasons of the server end in their own advice, such as "try again later".
const ADVICE = /[\s—;,.-]*(please )?(try again later|retry after \d+ seconds)$/i

function describeRefusal(problem: { detail?: unknown }, seconds: number): string {
  const detail = typeof problem.detail === 'string' ? problem.detail.replace(ADVICE, '') : ''
  const isGeneral = problemType(problem) === PROBLEM_RATE_LIMITED || detail === '' || detail === 'rate limit exceeded'
  const reason = isGeneral ? 'Too many requests' : detail.charAt(0).toUpperCase() + detail.slice(1)
  return `${reason}. Try again in ${inWords(seconds)}.`
}

async function explainWait(response: Response): Promise<Response> {
  const seconds = retryAfterSeconds(response)
  if (response.status !== 429 || seconds === undefined) return response
  const body: unknown = await response.json().catch(() => null)
  const problem = typeof body === 'object' && body !== null ? body : { type: 'about:blank', status: 429 }
  return new Response(JSON.stringify({ ...problem, detail: describeRefusal(problem, seconds) }), {
    status: 429,
    statusText: response.statusText,
    headers: { 'Content-Type': 'application/problem+json', 'Retry-After': String(seconds) },
  })
}

export const rateLimitMiddleware: Middleware = {
  async onResponse({ request, response }) {
    const seconds = retryAfterSeconds(response)
    if (response.status !== 429 || seconds === undefined) return response
    const delay = request.method === 'GET' ? takeTurn(seconds) : null
    if (delay === null) return explainWait(response)
    await wait(delay, request.signal)
    return explainWait(await sendAgain(request))
  },
}
