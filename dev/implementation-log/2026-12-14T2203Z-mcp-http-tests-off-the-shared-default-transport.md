# MCP HTTP tests off the shared default transport

Plan: `dev/plans/2026-12-14-test-audit-api-default-transport-plan.md` Phase 2, on `origin/dev` `770918eb`. That base contains PR #485's merge (`be2ab52d`), which released the file.

## What was built

| Item | Description |
|---|---|
| `internal/api/mcp_http_test.go` | `newOwnTransport(t)`: a clone of `http.DefaultTransport` for one test, closed in `t.Cleanup`. `connectWithKey`'s exchange recorder wraps it instead of `http.DefaultTransport`, and `rawPost` sends through a client with it instead of `http.DefaultClient`. The fix-status subtest's REST request uses `f.ts.Client()`. The file no longer uses the default transport. |

## Key decisions

- `connectWithKey` and `rawPost` have only an endpoint URL, so each test gets its own transport. The subtest that has the fixture uses the server's own client.
- **Exposure:** `TestMCPHTTP` is parallel, and the SDK client's legacy handshake sends `notifications/initialized`, which the endpoint answers 202 with no body. For such a response the transport pools the connection before it returns, so another test's server close can break it (the cause is recorded in the plan and in PR #489).

## Quality checks

- **Selection:** `go-tests-reaching --func connectWithKey --func rawPost --include-file mcp_http_test.go`, plus the control: `TestMCPHTTP` and `TestRoleRecompute_SingleGroup`, 15 cases.
- **Before** (`api-mcpdt-before`): `STATUS: PASS`, `CASES: 15`. **After** (`api-mcpdt-after`): `STATUS: PASS`, `CASES: 15`; `diff-cases` SAME.
- **Probe.** Temporary and serial, never committed, then removed (`zz_dt_probe_test.go`).
  - It builds one `newMCPHTTPFixture` and makes 300 handshakes through the real `connectWithKey` at the legacy revision, each a subtest with a key in a new org. A `PutIdleConn(nil)` trace hook on the context closes `http.DefaultTransport`'s idle connections.
  - **Before** (`api-mcpdt-probe-before`): 50 of 300 fail with `CloseIdleConnections called`, no other failure; 250 connect; the hook runs 600 times, two pooled connections per handshake.
  - **After** (`api-mcpdt-probe-after`, with only the three sites changed): 0 of 300 fail; 300 connect; the hook runs 600 times.
- **Race** (`api-mcpdt-race3`, `--count 3 --race`): 45 passes (3 × 15); no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
