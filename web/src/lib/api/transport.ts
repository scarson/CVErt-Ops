// ABOUTME: Sends the requests of the API client, each with a time limit that covers its whole answer.
// ABOUTME: Gives a request without an answer the form of a problem response, so callers see one kind of failure.

// Bounds one request, from sending it to the end of its answer. It is longer than the server's
// own limits: 14 seconds for a database statement, 30 for a call to the AI provider or a version
// check. The Go client has the same limit (internal/apiclient, RequestTimeout).
const REQUEST_TIMEOUT_MS = 60_000

/**
 * An answer that the client gives in place of the server. isUnconfirmed (problems.ts) reads a 503
 * and a 504 as "no answer came back".
 */
export function problemResponse(status: number, title: string, detail: string): Response {
  return new Response(JSON.stringify({ type: 'about:blank', title, status, detail }), {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  })
}

/** Stands in for the answer of a request that never reached the server, or whose answer broke off. */
export function networkErrorResponse(): Response {
  return problemResponse(
    503,
    'Network Error',
    'Could not reach the server. Check your connection and try again.',
  )
}

/**
 * Fetches and reads the whole answer. A request that outlasts the time limit is given up and
 * resolves to a 504 problem; any other failure, and an abort by the caller, rejects like fetch.
 */
export async function send(
  input: Request | string,
  init?: RequestInit,
  timeoutMs = REQUEST_TIMEOUT_MS,
): Promise<Response> {
  const callerSignal = input instanceof Request ? input.signal : undefined
  const controller = new AbortController()
  const passOnAbort = () => controller.abort(callerSignal?.reason)
  if (callerSignal?.aborted) passOnAbort()
  callerSignal?.addEventListener('abort', passOnAbort)

  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  try {
    const response = await fetch(input, { ...init, signal: controller.signal })
    const body = await response.arrayBuffer()
    // A status such as 204 allows no body, not even an empty one.
    return new Response(body.byteLength > 0 ? body : null, response)
  } catch (err) {
    if (!timedOut) throw err
    return problemResponse(504, 'No Answer', 'No answer came back from the server in time. Please try again.')
  } finally {
    clearTimeout(timer)
    callerSignal?.removeEventListener('abort', passOnAbort)
  }
}

/**
 * Sends a request again from response middleware. A rejection there bypasses the client's error
 * middleware, so a lost connection is converted here. An abort by the caller still rejects.
 */
export async function sendAgain(request: Request): Promise<Response> {
  try {
    return await send(request, { credentials: 'include' })
  } catch (err) {
    if (request.signal.aborted) throw err
    return networkErrorResponse()
  }
}
