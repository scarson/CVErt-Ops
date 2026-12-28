# Concurrent invitation accepts report errors on the test goroutine

## What was built

| Item | Description |
|---|---|
| `sendAuthed` (`internal/api/testserver_test.go`) | Builds and sends an authenticated request with the cookie, JSON content type and CSRF header, and returns an error that says whether building or sending failed. It does not take a `*testing.T`. |
| `doAuthed` | Calls `sendAuthed` and fails the test on its error, with the same message text as before. Every existing caller is unchanged. |
| `TestAcceptInvitation_ConcurrentAccept` (`internal/api/auth_test.go`) | Its two worker goroutines call `sendAuthed` and store any error by index; the test goroutine fails on it after `wg.Wait()`, then checks both statuses as before. Before, a transport error in a worker reached `t.Fatalf` through `doAcceptInvitation` and `doAuthed`, which Go allows only on the test goroutine. No assertion changed. |

No other worker goroutine in `internal/api` tests calls a `do*` helper (`rg -n 'go func|\.Go\(' internal/api -g '*_test.go' -A14`, checked in the plan review).

## Quality checks

- **Selection:** every top-level test reaching `doAuthed` by a source walk (63) plus `TestCreateOrg_Unauthenticated` as a control: 64 names, 96 cases.
- **Before** (`api-drift-sendauthed-before`, on the Phase 1 commit) and **after** (`api-drift-sendauthed-after`): PASS, 96 cases each; `diff-cases`: SAME.
- **Break** (`api-drift-break-sendauthed`): `sendAuthed` returns an error for paths ending in `/accept` → `auth_test.go:2298: accept[0]: POST /api/v1/auth/invitations/…/accept: injected break`, failing on the test goroutine; no panic or non-test-goroutine message. The injected lines were removed with the Edit tool.
- **Race** (`api-drift-concurrent-race3`, `--count 3 --race`): 3 passes, no `DATA RACE`.
- `go vet ./internal/api/`: clean.
