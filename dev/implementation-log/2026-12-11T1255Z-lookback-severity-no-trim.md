# Look-back severity buckets compare as the rule DSL does, without trimming

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (codex review round 1 nit: bucketing trimmed spaces the DSL does not).

## What was built

| Change | Where |
|---|---|
| `SeverityCounts.add` compares `strings.ToLower(severity)` without `strings.TrimSpace`, matching the DSL's `lower(cves.severity)` comparison. A padded value such as `" LOW "`, which no severity condition matches, counts as `unknown`. The doc comment says why. | `internal/alert/lookback.go` |
| `TestAggregateLookback`: the `" LOW "` row now counts as unknown, and a `"Low"` row keeps the low bucket covered (10 rows, `Low: 1`, `Unknown: 4`). | `internal/alert/lookback_test.go` |

## Decisions

- PLAN.md §10.6 and the OpenAPI field docs say severity is compared by `lower(severity)` / "without regard to case" and do not mention trimming, so they and the generated OpenAPI files are unchanged.

## Gotchas

- None.

## Quality checks

- Red first: `TestAggregateLookback` failed with `Low:2 Unknown:3` (the padded value bucketed as low).
- `go test ./internal/alert/ -count=1 -run 'DryRun|Lookback'`: pass (51.9 s).
- `golangci-lint run --allow-parallel-runners ./internal/alert/...`: 0 issues.
