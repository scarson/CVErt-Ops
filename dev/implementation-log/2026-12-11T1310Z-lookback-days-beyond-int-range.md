# lookback_days beyond Go's int range answers 422 at body.lookback_days

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: a JSON integer outside Go's int range failed the decode and answered 400 at `body`, where the plan requires 422 at `body.lookback_days` for any out-of-range integer).

## What was built

| Change | Where |
|---|---|
| `lookbackDays`, a named `int` with `UnmarshalJSONFrom`. A JSON number with no `.`, `e` or `E` is parsed with `strconv.ParseInt`; on `strconv.ErrRange` it takes the int of greatest magnitude with the literal's sign, so `dryRunOptions` refuses it as out of range. Any other value (a fraction, an exponent, a string, a boolean) is decoded as an `int`, which fails exactly as before. Both request bodies (`dryRunOptionsBody`, `dryRunRuleBody`) use `*lookbackDays`; `dryRunOptions` takes it. | `internal/api/alert_rules.go` |
| `TestDryRun_SavedRuleLookbackRefused` and `TestDryRunUnsaved_Refused`: `99999999999999999999` and `-99999999999999999999` answer 422 at `body.lookback_days`; `1.5`, `3e1` and `"30"` (and `true` on the saved route) answer 400 at `body`. | `internal/api/alert_rules_dry_run_test.go`, `internal/api/alert_rules_dry_run_unsaved_test.go` |

## Decisions

- Non-integer numbers keep their 400 at `body`, as the review asked. That includes `3e1`, which is mathematically an integer: decoding into an `int` refuses exponent syntax, and the plan does not ask for it to be accepted.
- `null` still means absent: jsonv2 sets a nil pointer for `null` without calling the method (`TestDryRunUnsaved_MatchesSavedRule` covers `"lookback_days":null`).
- The OpenAPI schema is unchanged: huma describes the named `int` as it described `int` (integer, nullable, 1 to 365). `TestOpenAPISpec` passes against the committed `openapi.json` without regenerating.

## Gotchas

- An error returned from `UnmarshalJSONFrom` gets the field's JSON pointer added by jsonv2, so the 400 messages for `1.5`, `"30"`, `3e1` and `true` are word for word the ones the plain `int` field gave (checked with a throwaway probe before the change).

## Quality checks

- Red first: both routes answered `99999999999999999999` and its negative with 400 at `body` ("json: unable to unmarshal JSON number ... into Go int within "/lookback_days": value out of range"); the non-integer cases already passed.
- `go test ./internal/api/ -count=1 -run 'TestDryRun_SavedRuleLookbackRefused|TestDryRunUnsaved_Refused|TestDryRunUnsaved_MatchesSavedRule|TestOpenAPISpec'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
