# Dry-run slot is held only while the rule is evaluated

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: both dry-run handlers held their server-wide slot while writing the response, so a client that stopped reading kept a slot after evaluation ended).

## What was built

| Change | Where |
|---|---|
| `runDryRun` takes a dry-run slot, runs the evaluator call, and gives the slot back in a deferred call, so a panic also frees it. It returns `errDryRunSlotsBusy` when no slot is free. Both `dryRunHandler` and `dryRunUnsavedRuleHandler` evaluate through it, so the slot is free before the response is written. | `internal/api/alert_rules.go` |
| `writeDryRunResult` sets a write deadline of `dryRunWriteTimeout` (30 s) through `http.NewResponseController(w).SetWriteDeadline` before writing the 200, logging any error other than `http.ErrNotSupported`, as `checkComponentsHandler` does with `checkWriteTimeout`. The server sets no global write timeout. | `internal/api/alert_rules.go` |
| `writeDryRunFailure` answers `errDryRunSlotsBusy` with the existing 503 and `Retry-After: 1` (`writeDryRunSlotsBusy`). | `internal/api/alert_rules.go` |
| `TestDryRun_SlotHeldOnlyWhileEvaluating` calls each handler directly with `blockingWriter` (from `check_test.go`), whose first `Write` blocks until the test releases it, and checks that `len(srv.dryRunSem) == 0` while the response is written, and that one write deadline of `dryRunWriteTimeout` was set before the first `Write`. `TestDryRun_SlotReleasedOnPanic` checks that a panicking evaluation frees its slot. The comment in `TestDryRun_ConcurrencyLimit` that explained the release order through net/http buffering now points at the direct test. | `internal/api/alert_rules_dry_run_unsaved_test.go` |

## Decisions

- The write deadline is set only before the 200 response, as in `check.go`. Error responses are small problem documents written after the slot is free.
- `dryRunWriteTimeout` is 30 s, the same as `checkWriteTimeout`.

## Gotchas

- The editor's import formatter added `github.com/go-chi/chi` (v1) for `chi.RouteCtxKey`; the module uses `github.com/go-chi/chi/v5`.

## Quality checks

- Red first: `TestDryRun_SlotHeldOnlyWhileEvaluating` failed in both subtests with `1 slots held while the response was written, want 0` and no write deadline set.
- `TestDryRun_SlotReleasedOnPanic` passed at once because `runDryRun` was written with its deferred release; with the release moved after the call (no `defer`) it failed with `1 slots held after the panic, want 0`, and passed again once restored.
- `go test ./internal/api/ -count=1 -run DryRun`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
