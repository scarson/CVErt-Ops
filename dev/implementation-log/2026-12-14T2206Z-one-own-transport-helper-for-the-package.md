# One own-transport helper for the package

## What was built

| Item | Description |
|---|---|
| `internal/api/testserver_test.go` | `newOwnTransport(t)` moves here from `mcp_http_test.go`, into the package's shared test-helper file. The ABOUTME names it. |
| `internal/api/deliveries_test.go` | `newDeliveryTestClient` builds its client on `newOwnTransport(t)`, instead of a second clone-and-cleanup of its own from PR #489. |
| `internal/api/mcp_http_test.go` | No longer declares `newOwnTransport`. `connectWithKey` and `rawPost` use the shared one. |

## Key decisions

- **Found by** the orchestrator's first read of PR #495: two helpers in `package api` cloned the default transport and registered `CloseIdleConnections` as cleanup. One implementation is kept.
- **No new probe:** the delivery client's transport is now built by the same code the MCP probe exercised.
- **`rawPost` builds a transport per call, by intent:** each call's transport is closed when the test ends, and no test relies on connections being reused between calls.

## Quality checks

- **Delivery test** (`api-dt-deliv-names.txt`, label `api-mcpdt-deliv-after`): `STATUS: PASS`, `CASES: 4`; `diff-cases` SAME against `api-dt-deliv-after`.
- **MCP selection** (`api-mcpdt-after-2`): `STATUS: PASS`, `CASES: 15`; `diff-cases` SAME against `api-mcpdt-before`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
