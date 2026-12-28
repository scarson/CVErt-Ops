# Dry-run review fixes: merge-seeded cap test, bounded timeout test, test-only setters, cap-warning attribution

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (review fixes for task 3, evaluator look-back, and task 4, unsaved-rule entry point)

## What was built

| Change | Where |
|---|---|
| `TestDryRunLookback_CandidateCap` seeds its 5,101 CVEs through `merge.Ingest` with hand-crafted NVD `CanonicalPatch` values (CVSS v3 8.0, `date_published`), using 8 concurrent workers (`ingestScoredCVEs`). There is no raw SQL insert or update. 10 CVEs are published a day before the fixed clock and 5,091 are published 100 days before it. A 30-day look-back counts the 10, and a 365-day look-back is over the cap. | `internal/alert/dryrun_lookback_test.go` |
| `Evaluator.dryRunTimeoutMS`, set to `dryRunStatementTimeoutMS` (10,000) in `New`; `DryRunRule` passes it to `dryRunTx`. `TestNew_SetsTheDryRunStatementTimeout` checks the default. | `internal/alert/evaluator.go`, `internal/alert/dryrun_tx_test.go` |
| `TestDryRunRule_StatementTimeoutIsTheTimeLimit` sets the timeout to 50 ms and calls under a 30 s context, so a dry-run that does not apply its timeout fails instead of hanging. | `internal/alert/dryrun_lookback_test.go` |
| `SetClock` and `SetDryRunTimeoutMS` live in `export_test.go` (package `alert`), so only tests can call them. | `internal/alert/export_test.go` |
| `DryRunRule` labels its failures `dry-run: ...`; `errors.Is(err, ErrDryRunTimeLimit)` still holds. | `internal/alert/evaluator.go` |
| `runCandidateQuery` takes a `candidateQuerySource{ruleID, orgID, path}`, and its candidate-cap warning adds `org_id` and `path` (`evaluate`, `dry_run`, `dry_run_lookback`). The cap counter is unchanged. | `internal/alert/evaluator.go`, `internal/alert/lookback.go` |
| `TestDryRunLookback_SeededCorpus` also checks the 365-day window's weeks: 53 entries, Monday 2025-03-31 through Monday 2026-03-30. The two comments in the other-org watchlist test sit on their own map entries. | `internal/alert/dryrun_lookback_test.go` |

## Decisions

- A cap warning's attribution goes in a small struct, which keeps `runCandidateQuery`'s parameter list readable.
- The pre-existing `TestDryRun_CandidateCapFailClosed` and `bulkInsertCVEs` are unchanged: they predate this branch, and moving them to the merge pipeline is listed as a follow-up.

## Gotchas

- With the 50 ms timeout, the timeout test takes about 0.2 s instead of 10 s.

## Quality checks

- Red before the fixes: the cap test's warnings had an empty `org_id` and no `path`, and the timeout test's error was labelled `query candidates: ...`. The cap test's other assertions already passed with merge seeding, in 11.1 s.
- Break test: with `DryRunRule` passing timeout 0, the timeout test failed after 30 s with `context deadline exceeded`, and did not hang. Restored afterwards.
- `go test ./internal/alert/ -count=1 -run 'DryRun|Lookback'`: 17 tests pass. `TestDryRunLookback_CandidateCap` ran in 6.9 s.
- `go test ./internal/alert/ -count=1 -run MoreThanCandidateCap`: 2 tests pass (evaluate path).
- `go test ./internal/api/ -count=1 -run DryRun`: pass. `go build ./...`: ok.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/... ./internal/store/...`: 0 issues.
