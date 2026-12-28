# Evaluator dry-run with a look-back window, in the read-only org-scoped transaction

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 3: evaluator look-back option, dry-run candidate query variant, cap handling)

## What was built

| Change | Where |
|---|---|
| `DryRunOptions{LookbackDays}`; `DryRunResult.Lookback *LookbackResult` (nil when no look-back is requested). | `internal/alert/evaluator.go` |
| `DryRun(ctx, ruleID, orgID, opts)` loads and compiles the saved rule, then calls `DryRunRule(ctx, compiled, orgID, opts)`, which runs the whole-corpus query and the look-back query in one `dryRunTx` (read-only, `app.org_id` set, no RLS bypass, 10 s statement timeout). A negative `LookbackDays` is an error. | `internal/alert/evaluator.go` |
| `Evaluator.now` (`time.Now` in `New`) and `SetClock`; the look-back reads the clock once per call. | `internal/alert/evaluator.go` |
| `candidateSelect(compiled, candidateIDs, columns, narrowing...)` builds both candidate statements; `candidateQuery` (realtime, batch, activation, whole-corpus dry-run) selects the same three columns as before. `runCandidateQuery[T]` holds the run, scan and cap check that `queryCandidates` had. | `internal/alert/evaluator.go` |
| `dryRunLookback`: selects `date_published`, `severity`, `in_cisa_kev` as well, adds `cves.date_published >= $since`, applies post-filters, then `aggregateLookback`; over the cap it returns `Partial: true` with `Counts == nil`. | `internal/alert/lookback.go` |
| `aggregateLookback(matched, days, now)` computes `since` itself, and a negative `days` gives no weeks and no counts instead of a panic. `isoWeek` names the week duration; `dryRunSampleLimit` serves both sample lists. | `internal/alert/lookback.go` |
| `store.SQLStateQueryCanceled` comment: PostgreSQL reports 57014 for a statement timeout and for a cancel request. | `internal/store/timeout.go` |
| The saved-rule dry-run handler passes `DryRunOptions{}`; the request body is task 5's. | `internal/api/alert_rules.go` |

## Decisions

- The look-back query runs when the whole-corpus query is over the cap: its window narrows the candidates, so it may fit, and its block reports `partial` on its own.
- A look-back over the cap increments `cvertops_alert_candidate_cap_exceeded_total` and logs the same warning as the other paths, because it shares `runCandidateQuery`.

## Gotchas

- `watchlistExpr` embeds the compile-time org ID, so a rule compiled for the caller's org cannot match another org's watchlist even without RLS. The RLS test therefore also runs a rule compiled for the owning org in the caller's transaction; only row-level security stops that one.
- The seeded corpus has no CVE with a NULL `date_published`; the NULL exclusion is covered by the aggregation unit test and by the cap test's bulk rows.

## Quality checks

- `go test ./internal/alert/ -count=1 -v -run 'DryRun|Lookback|TestProductMatch_SameAnswerOnEveryPath|TestApplyPostFilters_UsesORLogicForORRules|TestEvaluator_StoredOrRuleMixingRegexFailsClosed|TestEvaluator_CVEWithoutStatus|Candidate'`: all pass, including `TestDryRunLookback_SeededCorpus` (3 subtests), `TestDryRunLookback_CandidateCap`, `TestDryRunRule_OtherOrgWatchlistMatchesNothing` (app role), `TestDryRunRule_RefusesNegativeLookback`, `TestDryRunRule_StatementTimeoutIsTheTimeLimit` (lock on `cves`, 10 s) and `TestAggregateLookback_ReversedWindow`.
- `go test ./internal/api/ -count=1 -run DryRun -v`: 5 tests pass.
- Break tests, each restored: `bypassTx` in place of `dryRunTx` fails the RLS test (2 matches in the caller's org); dropping the `date_published >= since` narrowing fails the cap test (look-back partial when it should count 10); removing the negative-days guard fails its test.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/... ./internal/store/...`: 0 issues.
