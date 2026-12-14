# DSL copy-paste tests become named table rows

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-dsl-tables`
> **Plan:** `dev/plans/2026-12-14-test-audit-secure-logs-dsl-tables.md`, Phase 2 (test-suite audit findings AN-10 to AN-13). The plan is on branch `claude/test-audit-secure-logs` (PR #384).

## What was built

| Change | File | Description |
|---|---|---|
| `TestValidate` | `internal/alert/dsl/dsl_test.go` | 37 functions become rows under their old names: the 35 that check `hasError` (all except `ShortContainsWarning`, which stays standalone) and the two that require no entries at all. Each row keeps its check: no entries, no blocking error, or an error. The 20 error rows now name the field and message they expect, read from `validator.go`; the old functions accepted any error |
| `TestCompile` | `internal/alert/dsl/dsl_test.go` | 43 functions become rows. Each row holds, under its old name: <ul><li>the SQL fragments that must and must not appear;</li><li>the exact arguments;</li><li>watchlist IDs;</li><li>a `check` callback with checks equivalent to the old ones that are not plain substrings: case-insensitive fragments and array arguments (through the `sqlContainsFold` and `arrayArg` helpers), the post-filter count, the argument count</li></ul> |
| `t.Run` per row | `cve_id_test.go`, `dsl_test.go` (8 loops), `kev_fields_test.go` (3), `operator_value_refusal_test.go`, `regex_rules_test.go`, `sets_test.go` | 15 table loops run each row as a named parallel subtest. An outer `continue` becomes `return`; inner-loop `continue`s stay |
| Post-filter cases moved | `internal/alert/postfilter_test.go`, `internal/alert/dsl/postfilter_test.go` | Eight generic `dsl.ApplyPostFilters` cases move into a `TestApplyPostFilters` table in the dsl package, with every count and ID check. `internal/alert` keeps `TestApplyPostFilters_RegexMatch` for `cveSummary` and adds a `cve_id` filter check beside its description check |

Lines: 682 added, 1,163 removed across the 8 files. The golden SQL file and `where_golden_test.go` are unchanged.

## Key implementation decisions

- **Functions moved by syntax tree, not by hand.** The 80 functions were removed with the toolsmith tool `go-funcs` (`remove --names-file`), and each table was inserted with `insert-after`. Each row was transcribed from the function's printed body. Before any removal, the row names were checked against the removal list.
- **An empty section header removed.** "ILIKE Wildcard Escaping" headed only functions that are now `TestCompile` rows.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

| Package | Before (dev `36bd16ed`) | After |
|---|---|---|
| `internal/alert/dsl` | PASS, 289 cases (`20261214T091349Z-dsl-before`) | PASS, 430 cases (`...092333Z-dsl-after`) |
| `internal/alert` post-filter tests | PASS, 9 (`...091352Z-alertpf-before`) | PASS, 1 (`...092336Z-alertpf-after`) |

- **diff-cases** over both packages' logs, with an 88-entry rename map (package-qualified, every destination unique):
  - 0 removed, 0 status changed, 0 rename entries unmatched;
  - 133 added: the 130 loop subtests and the parents `TestValidate`, `TestCompile` and `TestApplyPostFilters`.
- **`--race --count 3`** on the dsl tests: PASS (`...092450Z-dsl-race3`).
- **Break tests** (each restored with `git checkout`):
  - (a) "value must be a JSON boolean" reworded in `validator.go`: only `TestValidate/InvalidBoolValue` red. The old function, which accepted any error, would have passed.
  - (b) `gte` compiled to `>` (`compiler.go:321-322`): `TestCompile/FloatGTE` red.
  - (c) `Negate` ignored in `matchesPostFilters`: `TestApplyPostFilters/RegexNegate`, `NegateWithPositive` and `ORLogicNegate` red.
- **golangci-lint** on `./internal/alert/dsl/...` and `./internal/alert/`: 0 issues.
- **Old names in the repository:** the hits are records that are not edited later: implementation-log entries, finished plans, coverage reports, and the campaign's inventory. None is living guidance, so none was changed.
