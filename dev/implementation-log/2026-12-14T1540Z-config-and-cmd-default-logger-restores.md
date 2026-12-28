# Config and cmd tests restore the log package after default-logger swaps

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-default-log-sites`
> **Context:** test-suite audit, alert-notify area. The orchestrator assigned the two remaining hand-made default-logger restores outside `internal/api`. PR #455 fixed the `internal/api` site and states the mechanism with Go 1.27.5 source lines. PR #457 added `internal/testutil/defaultlog`.

## What was built

Two test files, no production change:
- `internal/config/reloadable_test.go`: `TestLoadFromConfig_IgnoresZeroSSOKeys` installs its text handler with `defaultlog.Replace(t, slog.NewTextHandler(&logs, nil))`. The handler, the buffer and the assertions are unchanged.
- `cmd/cvert-ops/encryption_sentinel_test.go`: `TestServeAndWorkerRefuseUndecryptableSentinel` calls `defaultlog.Preserve(t)` before the serve and worker commands install their own logger. It keeps its own `logLevel` restore, which `defaultlog` does not cover.

Both tests are serial, with no parallel ancestor, so the guard in `defaultlog` (it calls `t.Setenv`) does not fire. The sentinel test already called `t.Setenv`; the config test did not.

## What the defect did at each site

slog.SetDefault with a handler other than slog's own points the standard `log` package at that handler. Restoring slog's own default does not undo that. slog's own default handler writes through the `log` package. So after either test, later records from the default logger still went to the replaced handler:
- **config:** to the test's discarded buffer, so they were lost. No later test in `internal/config` logs through the default logger. The only logging calls are in `reload.go`, whose tests run earlier, and in `LoadFromConfig`'s invalid-key branch, which no later test reaches. The evidence below therefore uses an uncommitted probe test.
- **cmd:** to the command's text handler on stderr. Records were not lost. Each was re-logged as one record whose level is the `log` package's level, INFO, whatever its original level. Its message was slog's formatted line, and the handler's `logLevel` gate applied. The parallel `TestAutoMigrate_ReturnsAndReleasesItsLock` resumes after the serial tests, so its line printed as `level=INFO msg="INFO migrations complete version=70"`.

## Quality checks

Runner `test-targeted`, named tests only. Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

| Label | Tree | Result | Observation |
|---|---|---|---|
| `dlog-config-before` | dev `e11086a6` | PASS, 13 cases | |
| `dlog-config-after` | fix | PASS, 13 cases; `diff-cases` SAME | |
| `dlog-config-probe-break` | hand-made swap plus probe | PASS, 2 cases | probe line printed **0** times |
| `dlog-config-probe-fix` | fix plus probe | PASS, 2 cases | probe line printed **1** time, `INFO defaultlog probe line` |
| `dlog-cmd-before` | dev `e11086a6` | PASS, 4 cases | `level=INFO msg="INFO migrations complete version=70"` |
| `dlog-cmd-after` | fix | PASS, 4 cases; `diff-cases` SAME | `INFO migrations complete version=70`, in slog's own format |
| `dlog-cmd-break` | hand-made restore | PASS, 4 cases | the command-handler form again |
| `dlog-config-race3`, `dlog-cmd-race3` | fix, `--race --count 3` | PASS; 39 and 12 pass events (13 and 4 cases, three times each); no `DATA RACE` | |

Notes on the runs:
- The config selection is the site test and the 12 tests after it in `reloadable_test.go`. The cmd selection is the site test and `TestAutoMigrate_ReturnsAndReleasesItsLock`.
- The probe was `TestZZProbe_DefaultLoggerReachesOutput` in a file sorting after `reloadable_test.go`, calling `slog.Info` once. It was run with the site test and deleted afterwards. It was never committed.
- The break trees were `git show HEAD:<file>`. The fix was restored afterwards with `cp`, and `git diff --ignore-cr-at-eol --stat` matched the fix.
- `go vet ./internal/config/ ./cmd/cvert-ops/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/config/... ./cmd/cvert-ops/...`: 0 issues.
