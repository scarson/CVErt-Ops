# SPA: retry of a request with a body after a token refresh

A codex review of the org-suspension PR (#305) found that the SPA never retried a request with a body after
a token refresh. `refreshMiddleware` in `web/src/lib/api/client.ts` retried a 401'd request with
`fetch(request.clone())`, but the first fetch had already read the body, so `clone()` threw, the catch
returned the synthetic 503 network-error problem, and the request was not sent again. Every POST, PUT or
PATCH that met an expired access token failed this way.

## What was built

- `refreshMiddleware.onRequest` stores an unsent copy (`request.clone()`) of each request before the first
  fetch; `onResponse` takes the copy out and sends it as the retry after a successful refresh.
- Two tests in `client.test.ts` send a POST and a PATCH through the configured client. The first fetch reads
  the body and answers 401, the refresh succeeds, and the test checks that the retry reaches the server with
  the same method, URL, CSRF header and body. Both failed with 503 before the fix.
- `networkErrorMiddleware` is registered first, so its `onError` runs last. openapi-fetch runs `onError`
  hooks in reverse order of registration and stops at the first one that returns a `Response`, which
  `networkErrorMiddleware` does for every request that was not aborted. Registered last, it ran first, and
  `orgAccessMiddleware.onError` never ran after a network failure, so that request's `requestNumbers` entry
  was never deleted: one entry leaked per failed org-scoped request. A test sends an org-scoped GET that
  fails to send and checks that `orgAccessMiddleware.onError` runs; it failed (0 calls) before the change.
  `networkErrorMiddleware` has no request or response hook, so its position changes nothing else.

## Key implementation decisions

- **The copies are in a `WeakMap` keyed by the `Request` object, not a `Map` keyed by the middleware `id`.**
  A `WeakMap` entry goes away with its request even when `refreshMiddleware.onResponse` does not run, as
  when a response handler registered after it throws, so no path leaves a copy behind.
- **The copy is made in `onRequest`, so middleware that changes requests is registered before
  `refreshMiddleware`.** The CSRF middleware is; the registration block in `client.ts` says so, and the tests
  check that the retry carries `X-Requested-By`.
- **A request that never passed through `onRequest` (a direct call of `onResponse`, as the unit tests make)
  falls back to `request.clone()`**, which works for a request without a body.

## Gotchas discovered

- **An openapi-fetch `onError` hook that returns a `Response` ends the error chain.** Middleware with an
  `onError` cleanup must be registered after any middleware whose `onError` converts the failure, or the
  cleanup never runs.

## Quality checks

- `npm run test:unit`: 50 files, 696 tests pass.
- `npm run lint` and `npm run type-check`: pass.
