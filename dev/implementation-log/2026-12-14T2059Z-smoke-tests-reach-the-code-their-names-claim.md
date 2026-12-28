# Smoke tests reach the code their names claim

API-U6b of the 2026-12-14 test audit (`dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md` Phase 3), on `origin/dev` `07292c55`, which contains PR #463.

## What was built

| Task | Change |
|---|---|
| 3.1 `TestMiddleware_RequestID_404` (`smoke_test.go`) | Requests `/api/v1/does-not-exist`, which the API router answers 404, instead of `/does-not-exist`, which the SPA fallback answers 200. Asserts the 404 as well as the `X-Request-Id` header. |
| 3.2 `TestPathTraversal_CVEEndpoint` | Runs on a fixture that reaches the CVE handler (`newCVEEndpointFixture`): a test database that stores CVE-2021-44228 through `merge.Ingest` of the mitre golden patch, an authenticated user, and a server on that database. The positive control `known_cve` (200, the record) runs first and stops the test if it fails. Then `..%2F..%2Fetc%2Fpasswd` must answer 404 `application/problem+json`, with status 404, a title and detail `CVE not found`, and no CVE data or `root:`. Before, a nil-store, unauthenticated server rejected the request in the auth middleware and the handler never ran. |
| 3.3 `TestHandler_RecoversHandlerPanic` (`server_test.go`, new) | Wraps a handler that panics with a sentinel in the root router's own middleware stack (`chi.Chain(router.Middlewares()...)`). The request carries a recording chi log entry. Asserts 500, and one `Panic` call with the sentinel and a non-empty stack. A deferred `recover` turns an escaped panic into a test failure. |
| 3.3 rename | `TestMiddleware_Recoverer_CVEPanic` becomes `TestAuthDiscover_NilStoreAnswers503AndServerStaysUp`. Its requests and assertions are unchanged; its comments and messages no longer speak of a panic, since nothing panics there. |

## Key decisions

- **The null-byte task was dropped (orchestrator, option (b)).** On the fixture, `GET /api/v1/cves/CVE-2021-44228%00injected` answered 500, and its body carried the database error text (`get cve detail: ERROR: invalid byte sequence for encoding "UTF8": 0x00 (SQLSTATE 22021)`). The plan's contract was the 404 "CVE not found". `TestNullByte_CVEEndpoint` stays exactly as on `dev`. Sam approved the product fix, and its stronger version follows that fix.
- The dated audit inventory (`dev/test-suite-audits/2026-12-14/inventory-internal-api.md:235,246`) keeps the old name: it records the finding as it stood.
- The fixture sends the access token as a `Cookie` header (gosec G124 forbids an `http.Cookie` literal; the internal `requestCookie` helper is not visible from `package api_test`). The test JWT secret carries an inline G101 suppression, as `mcp_http_test.go:64` does.

## Quality checks

- **Before** (`api-u6b-before`, `07292c55`): `STATUS: PASS`, `CASES: 4`.
- **After** (`api-u6b-after-2`): `STATUS: PASS`, `CASES: 6 (pass 6, fail 0, skip 0)`. `diff-cases --rename-map api-u6b-renames.tsv` (one entry, the rename): 0 removed, 2 added (`TestHandler_RecoversHandlerPanic`, `TestPathTraversal_CVEEndpoint/known_cve`), 0 status changes.
- **Breaks**, each restored:

  | Label | Temporary change | Result |
  |---|---|---|
  | `api-u6b-break-reqid` | the old path `/does-not-exist` | `smoke_test.go:436: … got status 200, want 404` |
  | `api-u6b-break-traversal-2` | the traversal step requests `/api/v1/cves/CVE-2021-44228` | `smoke_test.go:453: … status 200, want 404`, the wrong content type, and no problem body |
  | `api-u6b-break-recoverer` | `r.Use(middleware.Recoverer)` removed from `server.go` | `server_test.go:68: panic escaped the middleware chain: handler panic sentinel`. `server.go` restored with `git checkout` and never committed. |
- **Race** (`api-u6b-race3`, `--count 3 --race`, the four changed tests): each passed three times; no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
