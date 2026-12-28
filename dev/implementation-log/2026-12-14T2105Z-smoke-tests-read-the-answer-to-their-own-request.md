# Smoke tests read the answer to their own request

## What was built

| Item | Description |
|---|---|
| `internal/api/smoke_test.go` | `noRedirectClient(srv)`: a copy of the test server's client with `CheckRedirect` returning `http.ErrUseLastResponse`. `TestMiddleware_RequestID_404` and the CVE-endpoint fixture's `get` use it. The not-found helper's comment and message say exactly what it checks: neither the stored CVE's ID nor the `root:` marker in the body. |

## Key decisions

- **Found by** Astra's PR review of #478 (turn 30). The default `httptest` client follows redirects. A regression that redirected the traversal request to another missing CVE, or the 404 request to another 404, would have passed: the tests would have read the redirect target's answer. The current handlers answer directly, so no assertion changed its result.

## Quality checks

- **After** (`api-u6b-after-3`): `STATUS: PASS`, `CASES: 6 (pass 6, fail 0, skip 0)`. `diff-cases --rename-map` against `api-u6b-before`: 0 removed, 2 added, 0 status changes, as before.
- **Race** (`api-u6b-race3-2`, `--count 3 --race`, the two changed tests): PASS; no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
