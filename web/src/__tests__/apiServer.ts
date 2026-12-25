// ABOUTME: Stands in for the server behind fetch, so a spec runs the real API client and its middleware.
// ABOUTME: Import it before anything that imports the client, which keeps the fetch it finds when it loads.

type Responder = (request: { method: string; url: URL }) => Response | Promise<Response>

const responders = new Map<string, Responder>()
const received: { route: string; url: URL }[] = []

const API_BASE = '/api/v1'

// Node's Request refuses a relative URL, which a browser resolves against the page.
class PageRequest extends Request {
  constructor(input: RequestInfo | URL, init?: RequestInit) {
    super(typeof input === 'string' ? new URL(input, window.location.origin) : input, init)
  }
}

globalThis.Request = PageRequest
globalThis.fetch = async (input, init) => {
  const request = input instanceof Request ? input : undefined
  const method = request?.method ?? init?.method ?? 'GET'
  const url = new URL(request?.url ?? String(input), window.location.origin)
  const route = `${method} ${url.pathname.replace(API_BASE, '')}`
  received.push({ route, url })
  const responder = responders.get(route)
  if (!responder) throw new Error(`no response set for ${route}`)
  return responder({ method, url })
}

/** Sets the answer to a route, named as in `GET /admin/feeds`. */
export function respondTo(route: string, responder: Responder) {
  responders.set(route, responder)
}

/** The URLs requested on a route so far, oldest first. */
export function requestsTo(route: string): URL[] {
  return received.filter((r) => r.route === route).map((r) => r.url)
}

/** Forgets every answer and every request. */
export function resetApiServer() {
  responders.clear()
  received.length = 0
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

/**
 * An RFC 9457 problem with no type of its own, as the server sends most refusals. A 500 has the
 * one text the server gives for any failure of its own.
 */
export function problemResponse(status: number, detail = status === 500 ? 'internal error' : 'refused'): Response {
  return new Response(JSON.stringify({ type: 'about:blank', status, detail }), {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  })
}
