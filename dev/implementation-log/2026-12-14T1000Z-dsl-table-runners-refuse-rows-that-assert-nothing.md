# DSL table runners refuse rows that assert nothing

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-dsl-table-guards`
> **Context:** test-suite audit, alert-notify area. Follows PR #390. The orchestrator's independent row-by-row comparison of the 88 old functions with their rows found three ways a future row could assert less than it seems to; no current row was affected.

## What was built

| Guard | Test | Description |
|---|---|---|
| Unknown expectation | `TestValidate` (`internal/alert/dsl/dsl_test.go`) | The switch on `want` gets a `default` that fails the row. Before, a value outside `noEntries`, `noError` and `wantError` asserted nothing (an omitted `want` is `noEntries`, the strictest) |
| Empty message | `TestValidate` | A `wantError` row with no message text fails, instead of accepting any error on its field |
| No arguments | `TestCompile` | A `noArgs` field asserts that the query has no arguments. `args` stays nil for "not checked", and a row that sets both `args` and `noArgs` fails. No old function asserted zero arguments, so no row sets it today |
| Nothing asserted | `TestCompile` | A row with no SQL fragments, no `args`, no `noArgs` and no `check` fails. It would check only that the rule compiles (from the Astra review, turn 21) |

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **Tests:** `TestValidate` and `TestCompile` PASS, 82 cases, as in #390 (`20261214T095247Z-guards-after.jsonl`). No row changed.
- **Break tests**, one per guard, each a temporary row edit restored with `git checkout`:
  - `want: 7` on `ValidRule`: red, "row has unknown expectation 7";
  - an empty message on `UnknownField`: red, "row expects an error but names no message text";
  - `noArgs` beside `args` on `FloatGTE`: red, "row sets both args and noArgs";
  - `noArgs` on `FloatLT`, which has an argument: red, "args = [0.1], want none".
  - `FloatLT` with its fragments removed and nothing else set: red, "row asserts nothing about the compiled query" (`guards-break-empty`).
- **golangci-lint** `--allow-parallel-runners ./internal/alert/dsl/...`: 0 issues.
