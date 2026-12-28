# Ingest tests in parallel with the shared log capture; one merge ingest helper

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, units U-ingest-1 (SD-40, SD-41, SD-42) and U-merge-1 (the in-package part of SD-32, and SD-35). Plan: `dev/plans/2026-12-14-ingest-merge-test-cleanup-plan.md`. Commit `1aa1d316` on branch `claude/ingest-merge-test-cleanup`.

## What was built

| Change | Files | Description |
|---|---|---|
| Shared log capture (SD-41) | `internal/ingest/epss_test.go`, `handler_archive_test.go`, `handler_deadline_test.go`, `handler_test.go` | The 13 `captureLogs` calls use `testutil.CaptureDefaultLog(t, testutil.TextLog, nil)`; the local helper is gone. The shared capture makes Go refuse a parallel caller (`t.Setenv`) where the local one only had a comment. |
| Error detail on the same record | `handler_test.go` | `logLine` returns the one captured record containing a message. Three tests now check the error detail on that record. The error-detail check of `TestFeedHandler_RealtimeEval_ErrorDoesNotFailIngest` could not fail before (its other checks could): its evaluator error `"evaluation failed"` is part of the message `"realtime alert evaluation failed"`, so a record without the `error` attribute still matched. The evaluator now returns `"evaluator unavailable"`. Found in the Astra plan review. |
| Backoff table (SD-42) | `handler_test.go` | `TestBackoffDuration` with subtests `negative_input`, `zero`, `one`, `capped`, same assertions as the four functions it replaces. |
| Parallel (SD-40) | `epss_test.go`, `handler_deadline_test.go`, `handler_test.go`, `scheduler_test.go` | `t.Parallel()` in 26 tests (plus the backoff table). The 13 capturing tests and the 4 feed-registry tests stay serial; Go finishes them before it resumes any parallel test. |
| One ingest helper (SD-32, in-package part) | `internal/merge/kev_fields_integration_test.go`, `match_inputs_integration_test.go` | `ingestOrFatal` deleted; its 11 calls use `mustIngest`, which also names the CVE on failure. |
| Pointer helpers (SD-35) | `internal/merge/resolve_test.go` | `boolPtr` replaced by `new(true)`/`new(false)` (14 calls); `strPtr`, which had no callers, deleted. `f64Ptr` stays: `new(7)` has type `*int`. |

No production code changed.

## Evidence

All runs through `test-targeted go` with named tests; logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`.

Ingest, every test of the package by name (51 top-level tests before, 48 after the backoff fold). The first before run used this worktree at `7053f25b`, which only adds the plan to `40732f8b`; the other two used a detached worktree at `40732f8b`, alternating with the branch:

| Run | Package elapsed | Log |
|---|---:|---|
| before | 10.31 s | `20261214T090155Z-ingest-before` |
| after | 8.33 s | `20261214T090842Z-ingest-after-1` |
| before | 9.07 s | `20261214T091224Z-ingest-before-2` |
| after | 7.93 s | `20261214T091239Z-ingest-after-2` |
| before | 7.68 s | `20261214T091249Z-ingest-before-3` |
| after | 7.78 s | `20261214T091300Z-ingest-after-3` |

The saving is within the run-to-run spread. Container start and template migration take about 4 s of the package's time, and the inventory estimated about 1.5 s for SD-40; the change is worth keeping for the shared capture's enforcement and for `-race` in CI, but it does not show a clear local saving.

- Case set: ingest `diff-cases` with a rename map (`TestBackoffDuration_NegativeInput` → `TestBackoffDuration/negative_input`, `_Zero` → `/zero`, `_One` → `/one`, `_Capped` → `/capped`): removed 0, added 1 (the parent `TestBackoffDuration`), status changed 0; 61 cases to 62. Merge (72 cases): SAME.
- Loop rows without `t.Run` in changed tests, unchanged: `TestIngest_KEVFieldsFromGoldenCatalog` rows `CVE-2021-44228` and `CVE-2023-23752`; `TestResolveKEVFieldsClearedWhenNotInKEV` rows `nil` and `false`.
- Break tests, each restored with `git checkout --`:
  - Log messages at `internal/ingest/handler.go:366` and `epss.go:97` changed: `handler_test.go:422` and `epss_test.go:236`, "expected log message about sync state failure".
  - Backoff base 30 s → 31 s: `handler_test.go:650: backoffDuration(0) = 31s, want 30s` and `:657: backoffDuration(1) = 1m2s, want 1m0s`.
  - `"error", evalErr` removed from the evaluation failure record (`handler.go:227`): `handler_test.go:853: evaluation failure logged without its error detail`.
- `--race --count 3`: PASS for ingest (62 cases) and merge (72 cases).
- `golangci-lint run --allow-parallel-runners ./internal/ingest/... ./internal/merge/...`: 0 issues.
- Astra plan review (turn 7): three corrections, applied.

## Gotchas

- A substring check for a message and its error detail can pass when the detail is part of the message text. Pick an error text that does not occur in the message, and check it on the same record.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
