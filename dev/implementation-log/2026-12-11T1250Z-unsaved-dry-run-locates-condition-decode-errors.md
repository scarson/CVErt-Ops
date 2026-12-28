# Unsaved dry-run locates a malformed condition at its index

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (codex review round 1: structural errors inside a condition lost their index).

## What was built

| Change | Where |
|---|---|
| `dsl.ConditionDecodeError{Index, Key, Err}`: `Parse` and `ParseConditions` return it when the decoder's `*json.SemanticError` points inside a condition: `<conditions>/<i>` (the condition is not an object; `Key` empty) or `<conditions>/<i>/<key>` (a member of the wrong JSON type). The index and key come from the error's JSON Pointer (`conditionMember`), not from the message. Its message is the invalid-JSON message every other decode failure has, and it unwraps to the decoder's error. | `internal/alert/dsl/parser.go` |
| `parseDSL` is split: `parseRule` builds the payload and calls `dsl.Parse`; `parseErrorValidation` turns a parse error into a validation error at its condition and key (an unknown key as before, and a `ConditionDecodeError`). `parseDSL` keeps reporting a decode error at the rule level (index -1, no field), so create, update and validate answer as before. | `internal/api/alert_rules.go` |
| The unsaved dry-run handler uses `parseRule` and `parseErrorValidation`, then `dsl.Validate`, so `"operator": 5` in condition 1 answers 422 at `body.conditions[1].operator`, and a condition `5` at `body.conditions[1]`. | `internal/api/alert_rules.go` |
| `TestDryRunUnsaved_Refused` cases: wrong-typed `operator` and `field` in condition 1, condition 1 not an object, wrong-typed `value` in condition 1 (`body.conditions[1].severity`: the value is raw JSON to the decoder, so `Validate` refuses it under the condition's field, as before), and `conditions` not an array (`body.conditions`). | `internal/api/alert_rules_dry_run_unsaved_test.go` |
| `TestParse_ConditionDecodeError` (dsl unit test): index and key for `Parse` and `ParseConditions`, the unchanged message prefix, the decoder's error kept in the chain, and no `ConditionDecodeError` for a wrong-typed `conditions` member. | `internal/alert/dsl/dsl_test.go` |
| `TestAlertRule_WrongTypedConditionMemberIsRuleLevel` pins create (`body.conditions`) and validate (index -1, no field) for the same input. | `internal/api/alert_rules_test.go` |
| PLAN.md §10.6 (unsaved dry-run) names the two locations. The OpenAPI description already says `.<field>` is appended when the error names a member, so it and the generated files are unchanged. | `PLAN.md` |

## Decisions

- Create and update keep their own mapping, as instructed; locating these errors there too is an accepted follow-up. The located error type makes that a change to `parseDSL` alone.
- `parseDSL`'s doc comment sat above the `dslMeta` type and named an `onInvalid` callback that does not exist; it is now on `parseDSL` and describes what it returns.

## Gotchas

- A wrong-typed `value` never reaches the decoder as an error: `Condition.Value` is `json.RawMessage`. It behaves differently from `operator` and `field`, and was already located by `Validate`.

## Quality checks

- Red first: the three new decode cases in `TestDryRunUnsaved_Refused` failed at `body.conditions`. The dsl unit test was written before the type existed (it did not compile) and was not run red separately.
- `go test ./internal/alert/dsl/ -count=1`: pass.
- `go test ./internal/api/ -count=1 -run 'TestDryRunUnsaved_Refused|TestAlertRule_WrongTyped|TestAlertRule_Validate|TestAlertRule_Create'`: pass.
- `go test ./internal/api/ -count=1 -run 'DryRun|OpenAPI'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
