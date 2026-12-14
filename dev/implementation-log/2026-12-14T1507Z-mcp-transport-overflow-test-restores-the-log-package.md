# MCP transport overflow test restores the log package

## What was built

| Item | Description |
|---|---|
| `internal/api/mcp_transport_test.go`, `TestMCPTransport/what an overflow leaves in the logs and the HTTP metrics` | Captures the default logger with `testutil.CaptureDefaultLog(t, testutil.TextLog, nil)` instead of a hand-made `slog.SetDefault` swap restored with `defer slog.SetDefault(previous)`. Its assertion (no `response write failed` record) is unchanged. The `log/slog` import is gone. |

## Key decisions

- **The defect.**
  - The hand-made swap restored slog's default logger but not the standard `log` package's writer.
  - Go 1.27.5, `log/slog/logger.go:70-73`: `slog.SetDefault` with a handler that is not slog's built-in default calls `log.SetOutput(&handlerWriter{…})` and `log.SetFlags(0)`. `SetDefault(previous)` with the built-in default skips that branch (`:64-70`), so the `log` package keeps writing into the subtest's handler.
  - `log/slog/logger.go:51`, `log/slog/handler.go:122` and `log/log.go:249-252`: the built-in default handler writes each record through `log.std`.
  - So every default-logger record written after the subtest, by any test in the binary, went into the subtest's discarded `bytes.Buffer`.
  - `testutil.CaptureDefaultLog` restores the `log` package's writer and flags as well (`internal/testutil/logcapture.go:88-90,106-112`).
- **Effect in package runs.**
  - In the wave 4 whole-package log (`runs/wave-4/20261214T113233Z-wave4-api.jsonl`), the last default-logger line is at 05:32:54.43, the overflow subtest runs at 05:32:54.76, and the remaining 32 s print none.
  - After this fix, whole-package runs show `TestMCPHTTP`'s 79 server log lines: 73 INFO access-log lines and 6 intended ERROR records that it provokes and does not assert. They are the true output, not a regression.
  - Asserting those records needs a logger dependency on `Server`, a production change. The orchestrator recorded it for Sam; `TestMCPHTTP` stays as it is.
- **Scope.** The orchestrator found 12 more hand-made swaps in 7 files outside `internal/api` and asked the infra session for a helper. Not changed here.

## Quality checks

- **Before** (`api-mcplog-pair`, `TestMCPTransport` and `TestMCPHTTP` on `90bd6af3`): `STATUS: PASS`, `CASES: 35`; 0 default-logger lines. `TestMCPHTTP` alone (`api-mcplog-assess`) prints 79.
- **After** (`api-mcplog-pair-after`): `STATUS: PASS`, `CASES: 35 (pass 35, fail 0, skip 0)`; `diff-cases` SAME. 79 default-logger lines (6 ERROR). The overflow subtest passed.
- **Break** (`api-mcplog-break`): the hand-made swap restored from `HEAD` → 0 default-logger lines again. Fix restored with `cp` from a saved copy.
- **Race** (`api-mcplog-race3`, `--count 3 --race`): both tests passed three times; no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
