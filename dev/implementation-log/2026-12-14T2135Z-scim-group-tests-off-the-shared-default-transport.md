# SCIM group tests off the shared default transport

Plan: `dev/plans/2026-12-14-test-audit-api-default-transport-plan.md` Phase 1 (Astra turn 32), on `origin/dev` `a4b697b0`.

## What was built

| Item | Description |
|---|---|
| `internal/api/scim_groups_handler_test.go` | `scimRequest` sends through `env.ts.Client()`, the test server's own client, instead of `http.DefaultClient`. Its doc comment says why. The two raw PATCH sends (`:604`, `:644`) pass `env.ts.Client()` too, so the file uses no shared client. |

## Key decisions

- **The cause** (Go 1.27.5, from PR #470's diagnosis):
  - for a bodyless response, the transport pools the connection before it hands the response to `RoundTrip` (`net/http/transport.go:2552-2568`);
  - another test's `httptest.Server.Close` calls `CloseIdleConnections` on `http.DefaultTransport` (`net/http/httptest/server.go:515`);
  - `roundTrip` can then see the close before the response (`transport.go:3114-3126`).

  The parallel DELETE tests get bodyless 204s. A server's own client has its own transport, which only that server closes.
- **The MCP HTTP site** (`mcp_http_test.go`) is deferred: PR #485 holds it.
- **The other site found**, `TestRotateAndReplay_RecoversChannel` in `deliveries_test.go`, was reported to the orchestrator.

## Quality checks

- **Selection** (`go-tests-reaching --func newSCIMGroupTestEnv`, plus the control): 22 names, 32 cases.
- **Before** (`api-dt-before`): `STATUS: PASS`, `CASES: 32`. **After** (`api-dt-after`): `STATUS: PASS`, `CASES: 32`; `diff-cases` SAME.
- **Probe.** Temporary, not committed: an instrumented `scimRequest` and the serial test `zz_dt_probe_test.go`, both removed with `git checkout` and `rm`.
  - It drives the real `scimRequest`, sending a DELETE of a missing group 500 times, each a subtest, and requires a bodyless 204 each time (`ContentLength` 0, no transfer encoding).
  - A `PutIdleConn(nil)` trace hook closes `http.DefaultTransport`'s idle connections each time.
  - **Before** (`api-dt-probe-before`): 113 of 500 iterations fail with `CloseIdleConnections called`, 387 get the 204, the hook runs 500 times, and there are no other failures.
  - **After** (`api-dt-probe-after`, with only the client expression changed): 0 failures, 500 of 500 get the 204, and the hook runs 500 times.
- **Race** (`api-dt-race3`, `--count 3 --race`): 96 passes (3 × 32); no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
