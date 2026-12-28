# A rule over the condition limit gets that error alone

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: a request with thousands of invalid conditions got one 422 error per condition).

## What was built

| Change | Where |
|---|---|
| `dsl.Validate` checks the 100-condition limit first. Over the limit it returns only the rule-level `a rule may hold at most 100 conditions` error, with `hasEPSS` and `isEPSSOnly` false, and validates no condition. Before this, every condition was validated first, so a body of thousands of invalid conditions (within the 1 MiB body limit) got a 422 with one detail per condition. The `else` around `validatePackageCorrelation` is gone, because that check is now reached only within the limit. | `internal/alert/dsl/validator.go` |
| `TestValidate_ConditionLimitReportsOnlyTheLimit`: 101 and 1,000 conditions, under `and` and `or`, each invalid in one of four ways (unknown field, invalid operator, wrong-typed value, bad regex), give exactly one error. | `internal/alert/dsl/dsl_test.go` |
| `TestDryRunUnsaved_Refused` case `500 invalid conditions`: one 422 detail, at `body.conditions`. | `internal/api/alert_rules_dry_run_unsaved_test.go` |

## Decisions

- The change is in `dsl.Validate`, so it applies to every caller: create, update, validate and the unsaved dry-run. The validate endpoint therefore answers an over-limit rule with the limit error alone and `is_epss_only`/`has_epss_condition` false.
- The other rule-level checks (products, `and` set limit, `or` with regex, regex narrowing) are also skipped over the limit; the limit error is enough to refuse the rule.

## Gotchas

- No existing test asserted the per-condition errors of an over-limit rule; `TestValidate_ConditionLimit` already expected one error for 101 valid conditions and is unchanged.

## Quality checks

- Red first: the dsl test failed with 102 to 1,002 errors; the handler case failed listing `body.conditions[0].nope`, `body.conditions[1].nope`, and so on.
- `go test ./internal/alert/dsl/ -count=1`: pass.
- `go test ./internal/api/ -count=1 -run TestDryRunUnsaved_Refused`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/...`: 0 issues.
