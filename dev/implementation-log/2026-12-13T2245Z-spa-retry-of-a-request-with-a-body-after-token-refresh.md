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

## Key implementation decisions

- **The copies are in a `WeakMap` keyed by the `Request` object, not a `Map` keyed by the middleware `id`.**
  openapi-fetch stops running `onError` hooks at the first one that returns a `Response`, and
  `networkErrorMiddleware`, registered last, runs first and always returns one for a request that was not
  aborted. So `refreshMiddleware.onError` would never run after a network failure, and an id-keyed entry
  would never be removed. A `WeakMap` entry goes away with the request.
- **The copy is made in `onRequest`, so middleware that changes requests is registered before
  `refreshMiddleware`.** The CSRF middleware is; the registration block in `client.ts` says so, and the tests
  check that the retry carries `X-Requested-By`.
- **A request that never passed through `onRequest` (a direct call of `onResponse`, as the unit tests make)
  falls back to `request.clone()`**, which works for a request without a body.

## Gotchas discovered

- **`orgAccessMiddleware.onError` does not run after a network failure either**, for the same
  `onError` short-circuit, so its `requestNumbers` entry for that request is never deleted. Each failed
  org-scoped request leaves one map entry. Not fixed here; reported as a follow-up.

## Quality checks

- `npm run test:unit`: 50 files, 695 tests pass.
- `npm run lint` and `npm run type-check`: pass.
