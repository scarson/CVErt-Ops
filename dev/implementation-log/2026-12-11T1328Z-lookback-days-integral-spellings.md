# lookback_days accepts an integer however the JSON number writes it

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: `30.0` and `3e1` are integers under JSON Schema, which the OpenAPI document uses for `lookback_days`, but both dry-run routes answered them 400).

## What was built

| Change | Where |
|---|---|
| `lookbackDays.UnmarshalJSONFrom` decodes any JSON number whose value is an integer, through `integralValue`; an integer beyond the int range clamps to the int of greatest magnitude with its sign, so `dryRunOptions` answers it 422 at `body.lookback_days`. A number with a fractional part, and any non-number, is decoded as an `int` and fails with the same 400 as before. | `internal/api/alert_rules.go` |
| `integralValue` reads the literal in decimal: the digits of the whole and fractional parts with leading zeros dropped, the trailing zeros counted into the power of ten, and the exponent from `exponentValue`, which saturates at `maxExponent` (2^40). The value is `significant × 10^scale` with `significant` ending in a nonzero digit, so it is an integer exactly when `scale >= 0`. With more digits than the largest int it clamps; otherwise `strconv.ParseInt` on at most 19 digits gives the value, clamping on `ErrRange`. | `internal/api/alert_rules.go` |
| Saved route: `1e400`, `-1e400`, `1e99999999999999999999`, `36.6e1`, `0.0` and `-0.5e1` answer 422 at `body.lookback_days`; `30.000000000000000000001`, `1e-400` and `12345678901234567890.5` answer 400 at `body`; `30.0`, `3e1`, `3.0E+1` and `300e-1` answer 200 with `days` 30. Unsaved route: `1e400` and `36.6e1` answer 422, `1.5` and `1e-400` answer 400, `30.0` and `3e1` answer 200 with `days` 30. | `internal/api/alert_rules_dry_run_test.go`, `internal/api/alert_rules_dry_run_unsaved_test.go` |
| `TestIntegralValue`: the cases above, the int boundaries (MaxInt, MaxInt+1, MinInt, MinInt-1, MaxInt written as `...70e-1`), zeros (`-0`, `0.000e-9`) and 100,000-digit literals. | `internal/api/lookback_days_test.go` |

## Decisions

- The review suggested `math/big` (`big.Float` or `big.Rat`) for exact parsing. Neither is used. `big.Rat.SetString` refuses an exponent above 10^6 (`math/big/ratconv.go`), so `1e99999999999999999999`, an integer, would answer 400; below that limit it computes 5^exponent, a multi-megabit number for one request field. `big.Float` at a fixed precision rounds, so `12345678901234567890.5` would read as an integer. `big.Int.SetString` on a long digit string costs time quadratic in its length. Reading the decimal literal directly is exact, needs no float, and is linear in the literal's length.
- The OpenAPI schema is unchanged (integer, 1 to 365): under JSON Schema `30.0` is an integer, so the schema already allowed what the handlers now accept. `openapi.json` and `schema.d.ts` need no regeneration.

## Quality checks

- Red first: both routes answered `1e400`, `36.6e1`, `0.0` and `-0.5e1` with 400 at `body`, and `30.0`, `3e1` and `300e-1` with 400.
- `go test ./internal/alert/dsl/ -count=1`: pass.
- `go test ./internal/api/ -count=1 -run 'DryRun|AlertRule|Validate|OpenAPI|IntegralValue'`: pass.
- `go test ./internal/alert/ -count=1 -run 'DryRun'`: pass.
- `go build ./...`: pass. `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
