# Groups tests use the shared request and server helpers

## What was built

| Item | Description |
|---|---|
| The ten request helpers of `internal/api/groups_test.go` | Each body is now `t.Helper()` and one `return doAuthed(...)` call, with the same method, path and body. Signatures and doc comments are unchanged. `doAuthed` sets the same cookie, JSON content type and CSRF header under the same conditions, so the helpers are equivalent for their existing call sites; transport-failure messages now come from `doAuthed`. |
| The file's 23 servers | `_, ts := newRegisterServer(t, db, "open")` became `ts := newTestServer(t, db).ts`. The default config is the same (JWT secret, open registration, Argon2 limit, pending-token TTL, SSO key, no previous secret). The tests still register and log in over HTTP, and no assertion changed. |
| Imports | `bytes` removed. |

Line count: 1,041 → 968 (109 lines removed, 36 added).

## Quality checks

- **Selection** (`api-adopt-names.txt`, 37 names): the file's 23 tests, the four tests outside it that call its helpers (`TestAuditIntegration_Groups`, `TestRemoveMember_DeletesGroupMemberships`, `TestWatchlist_PatchGroupID`, `TestWatchlist_GroupMustBelongToOrg`), the control `TestRoleRecompute_SingleGroup`, and the nine `TestDBLockout_*` tests for the next commit.
- **Runs**: before (`api-adopt-before`) and after (`api-adopt-after`) both `STATUS: PASS`, `CASES: 55 (pass 55, fail 0, skip 0)`; `diff-cases` SAME.
- **Breaks**, both temporary edits to `testserver_test.go` (held by PR #409), never committed and restored with `git checkout`:
  - `api-adopt-break-csrf`, the `X-Requested-By` header skipped in `sendAuthed`: `TestCreateGroup_Success` FAILS with `groups_test.go:93: create group: got 403, want 201`; the GET witness `TestGetGroup_NotFound` PASSES.
  - `api-adopt-break-builder`, the default `RegistrationMode` set to `invite-only` in `newTestServer`: `TestCreateGroup_AsViewer` FAILS on Bob's second registration, `groups_test.go:129: register: got 403, want 201`. Alice's first-user registration still succeeds, which shows the test takes its config from `newTestServer`.
- `go vet ./internal/api/`: clean.
