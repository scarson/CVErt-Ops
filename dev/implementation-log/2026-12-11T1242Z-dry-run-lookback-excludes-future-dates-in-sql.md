# Dry-run look-back: the window's end is in the candidate query

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (codex review round 1: future-dated CVEs consumed the look-back's candidate cap).

## What was built

| Change | Where |
|---|---|
| The look-back candidate query adds `cves.date_published <= now` beside `cves.date_published >= since`, with `now` the clock value `DryRunRule` reads once per request. CVEs with a future `date_published` (feeds send them) no longer count toward the 5,000-candidate cap, so they cannot make a look-back partial whose window holds 5,000 or fewer matches. `aggregateLookback` still checks the window in Go. | `internal/alert/lookback.go` |
| `TestDryRunLookback_CandidateCap` seeds 10 CVEs a day before now, 4,990 a hundred days before, 1 ten days after now and 1 three hundred days before (5,002, through `merge.Ingest`). A 150-day look-back holds exactly the cap's 5,000 plus the future one: it must not be partial and must count 5,000. The 30-day and 365-day cases (look-back under the cap, look-back over it) stay, and the cap warnings list gains the 150-day run's whole-corpus warning. | `internal/alert/dryrun_lookback_test.go` |
| §10.6 states the look-back query's two bounds. | `PLAN.md` |

## Decisions

- The seeding was rearranged rather than extended: the boundary case needs a window holding exactly 5,000 eligible rows, and arranging the groups so that one set serves all three cases ingests 5,002 CVEs instead of the previous 5,101.

## Gotchas

- None.

## Quality checks

- Red first: the 150-day case failed with `Partial:true Counts:<nil>` (the future-dated CVE pushed the candidate query to 5,001 rows).
- `go test ./internal/alert/ -count=1 -run 'DryRun|Lookback'`: pass (50.6 s).
- `golangci-lint run --allow-parallel-runners ./internal/alert/...`: 0 issues.
