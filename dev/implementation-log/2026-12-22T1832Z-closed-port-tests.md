# Tests that dial a refused port use one that nothing can take

`TestMCPStartup` failed in CI: one subtest closed a test server and dialled its address as "no connection", and a parallel subtest's new server had been given the same port. The first got an answer (418) and the second an unexpected request.

- `cmd/cvert/mcp_test.go` and `cmd/cvert-ops/auto_migrate_test.go` now dial `127.0.0.1:1`, as `closedPort` in `internal/notify` and other tests do. The system assigns ephemeral ports from a higher range, so no test server can get port 1.
- The migration test had the same fault and had not failed.
- Searched the other tests for a server or listener that is closed and then dialled: none.
