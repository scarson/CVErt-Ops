# DSL validation errors stay bounded however many invalid values a condition lists

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: one condition listing many invalid enum values got one 422 error per value, each quoting the value and the valid list, so a request within the 1 MiB body limit could build a much larger response on create, update, validate and the unsaved dry-run).

## What was built

| Change | Where |
|---|---|
| `maxInvalidValueErrors = 5`: `invalidValueMessages` gives an error for each of the first 5 invalid values of one condition's list, then one error "and N more values are not valid for "<field>"" ("and 1 more value is ..." for one). Used for `severity` in/not_in (enum fields) and `affected.ecosystem` in/not_in (affected fields with an enum). | `internal/alert/dsl/validator.go` |
| `maxEchoedValueLen = 64`: `echoValue` quotes a request value as `%q` does, cut at 64 characters (runes, not bytes) with `...` after the closing quote. Applied to the invalid enum/ecosystem value (list and scalar), the unknown field name, and the operator in `msgInvalidOperator` (whose operator verb is now `%s`; `Compile`'s two uses pass `echoValue(c.Op)` too). | `internal/alert/dsl/validator.go`, `internal/alert/dsl/compiler.go` |
| `timeValueMessage`: `time.Parse`'s error quotes the whole value twice, so a time value over 64 characters gets "value "<cut>"... must be RFC 3339 time"; a shorter one keeps the parser's detail. | `internal/alert/dsl/validator.go` |
| dsl tests: 10,000 invalid values for `severity` and `affected.ecosystem`, in and not_in, give exactly 6 errors with the summary counting 9,995; exactly 5 invalid give 5; 6 invalid among valid ones give "and 1 more value"; a 100,000-character value is quoted cut in every message that quotes it (enum eq/in, ecosystem eq/in, time, unknown field, operator); 64 two-byte characters are quoted whole. | `internal/alert/dsl/validation_bounds_test.go` |
| Handler case: an unsaved dry-run with one condition of 10,000 invalid severities answers 422 with 6 errors at `body.conditions[0].severity`. | `internal/api/alert_rules_dry_run_unsaved_test.go` |

## Places checked and left as they are

- `affected.cpe_product`: `productValues` already stops at the first refused value (one error per condition), its refusals quote nothing, and the unmapped-product warnings are capped at 50 per rule by the product limit, each value at most 255 characters (`check.maxProductValueLen`).
- `affected.package`: one "must not be empty" / empty-list error per condition; nothing quoted.
- Regex patterns: refused above 256 characters before compiling, so the compiler's error quotes at most 256 characters, once per condition.
- JSON type errors ("value must be a JSON array of strings: ...") name the Go type and a JSON pointer, not the value.
- The error location still carries the condition's field name (`body.conditions[i].<field>`) for an unknown field, once per condition within the 100-condition limit, so it is bounded by the request's own size rather than growing with a list. The location contract is unchanged.

## Gotchas

- The PostToolUse gofmt hook rewrote `validator.go` with LF endings; git normalises it, and `git diff` shows only content changes.

## Quality checks

- Red first: dsl tests gave 10,000 errors per condition and 100,000-byte messages; the handler case, run with the cap temporarily set to `1 << 30`, failed with 10,000 locations.
- `go test ./internal/alert/dsl/ -count=1`: pass.
- `go test ./internal/api/ -count=1 -run 'DryRun|AlertRule|Validate|OpenAPI'`: pass.
- `go build ./...`: pass. `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
