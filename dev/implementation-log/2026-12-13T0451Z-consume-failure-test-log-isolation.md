# Consume failure test log isolation

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `a5a8a0ee`
> **Follows:** `2026-12-13T0444Z-refresh-consume-failure-test-and-lock-wait-bounds.md` (`TestRefreshConsumeFails_NoCookies`, which forces the consume's foreign-key check to fail and checks the 500 answer and the logged error)

## What was built

| Change | File | Description |
|---|---|---|
| Log package restore | `internal/api/auth_test.go` | `TestRefreshConsumeFails_NoCookies` saves `log.Writer()` and `log.Flags()` before swapping the slog default and restores both in its cleanup, with `slog.SetDefault` of the saved logger. |
| Locked buffer | `internal/api/auth_test.go` | `lockedBuffer`: `Write` and `Snapshot` under one mutex. The test reads its log records only through `Snapshot`. |
| Attributable records | `internal/api/auth_test.go` | The assertion requires exactly one record whose `msg` starts with `refresh`, and it must be the ERROR `refresh: consume old token` naming `refresh_tokens_user_id_fkey`. Records from other tests' goroutines no longer count. |

## Key implementation decisions

- **Why the log package needs restoring.** `slog.SetDefault` with a handler other than the built-in default also calls `log.SetOutput` with a writer into that handler and `log.SetFlags(0)`. `slog.SetDefault` with the saved default logger does not reverse that, so without the restore `log.Print` output from later tests in the binary goes into this test's buffer.
- **Why a mutex.** The test is not parallel, but goroutines started by earlier tests (for example a delayed email warning) can still log while it runs, so writes and the final read can be concurrent.

## Gotchas discovered

- **Other tests in `internal/api` share the restore gap (pre-existing, not changed here).** They swap the slog default and restore only slog: `channel_test_notification_test.go:106`, `check_test.go:402` and `545`, `contract_test.go:673`, `dry_run_failure_test.go:25` and `111`, `log_middleware_test.go:23`, `middleware_site_admin_test.go:254`, `orgs_test.go:1306`. Most also read a plain `bytes.Buffer`. A shared helper that swaps both loggers and returns a locked buffer would serve all of them.

## Quality checks

- `go test ./internal/api/ -run 'TestRefreshConsumeFails_NoCookies' -count=20 -race`: 20 of 20 pass, no data races. The race detector works on this host (cgo with scoop mingw gcc). Before the change the same command also passed: run alone, the test has no concurrent writers.
- `go test ./internal/api/ -run 'TestRefresh|TestLogout' -count=1`: 14 pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite not run.
