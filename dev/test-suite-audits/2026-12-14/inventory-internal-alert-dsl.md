# Inventory: `internal/alert/dsl`

Area `alert-notify`. Audited commit `36c52358`. Static analysis plus the baseline log `baseline/internal-alert-dsl.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 10 (4,951 lines; `dsl_test.go` alone 2,902) | `ls internal/alert/dsl/*_test.go`; `wc -l internal/alert/dsl/*_test.go` |
| Top-level tests | 233 | `INV --summary --format md internal/alert/dsl` |
| Test cases including subtests | 279 | `TTR B/internal-alert-dsl.jsonl` (`packages.tsv`, `leaf_tests` plus parents) |
| `t.Parallel` at top level | 226; serial 7 (all in `postfilter_test.go`, pure functions, no reason to be serial) | `INV --summary` |
| `NewTestDB`, `SeedCorpus`, `Setenv`, `Sleep`, `httptest` | 0 each | `INV --summary` ("call totals") |
| `t.Run` calls | 11 | `grep -c 't.Run(' internal/alert/dsl/*_test.go` |

## 2. Time

Package elapsed 0.86 s; run window 0.18 s; mean 16 tests in flight (`TTR`, `summary.md`). Nothing to gain on time.

## 3. Fakes and helpers

`mustParse`, `compileRule`, `sqlOf`, `whereOf`, `hasError`, `hasWarning`, `assertOneArrayArg` (`dsl_test.go`). `testTarget` (`postfilter_test.go:11`) is the only fake. Nothing duplicates `internal/testutil`.

## 4. Tests that cannot fail, or pass a broken implementation

| Tests | Problem | Command |
|---|---|---|
| 20 `TestValidate_*` tests that expect an error | They assert `hasError(errs)` (`dsl_test.go:1343`): any error of severity `error` passes. A validator that rejects the rule for a different reason (another field, a parse slip) still passes. Example: `TestValidate_InvalidOp` (`dsl_test.go:385`) does not check that the error names the operator | `awk` over `dsl_test.go`: functions of at most 11 lines that call `dsl.Validate(r, false)` and `!hasError(errs)` |
| `TestCompile_FloatLT` (`dsl_test.go:665`) and similar substring checks | `strings.Contains(sql, "<")` also passes for `<=`; most scalar compile tests check substrings of the SQL, while `where_golden_test.go` pins the exact SQL for eight multi-condition shapes only | read |

## 5. Duplicates and copy-paste tables

| What | Count | Command | Proposal |
|---|---|---|---|
| `TestValidate_*` functions that are one body with a different rule JSON and an expect-error flag | 36 (20 expect an error, 16 expect none), about 330 lines | `awk '/^func Test/{name=$2; start=NR; body=""} {body=body"\n"$0} /^}/{ if (name!="") { n=NR-start+1; if (body ~ /dsl\.Validate\(r, false\)/ && body ~ /hasError\(errs\)/ && n<=11) c++; name="" } } END{print c}' internal/alert/dsl/dsl_test.go` | One table with named `t.Run` subtests (`TestValidate/<old name>`); each error row names the expected field and message substring, which fixes section 4 |
| `TestCompile_*` functions of the shape compile, `sqlOf`, substring check | 43, about 450 lines | same `awk` with `name ~ /^TestCompile/ && body ~ /sqlOf\(t, c\)/ && n<=13` | One table, or move the scalar shapes into `whereGoldenRules` so the exact SQL is pinned |
| Loops over table rows without `t.Run` | 15 tests: `cve_id_test.go:12`, `dsl_test.go:2348,2445,2483,2593,2679,2746,2785,2854`, `kev_fields_test.go:59,90,121`, `operator_value_refusal_test.go:58`, `regex_rules_test.go:116`, `sets_test.go:459` | `awk` scan for `for _, tc := range tests` style loops in a test with no `t.Run` (command in `inventory-alert-notify-small.md`, section "Commands") | Wrap rows in `t.Run` so each is visible in the log |

## 6. Placement

`internal/alert/postfilter_test.go` (9 tests, package `alert`) tests the generic `dsl.ApplyPostFilters` with `cveSummary` targets; `internal/alert/dsl/postfilter_test.go` (7 tests) tests the same function with `testTarget`. Overlapping pairs: `NoFilters`/`EmptyFilters`, `RegexNegate`/`Negate`, `MultipleFiltersAND`/`ANDLogic`, `ORLogic`/`ORLogic`, `NegateWithPositive`/`ANDWithNegate`. Inputs differ, so none is provably identical. The only behaviour `alert` adds is `cveSummary.PostFilterField` (`internal/alert/evaluator.go:52`), which one test there covers well enough. Finding AN-13 in `inventory-alert-notify-small.md` holds the proposal (fold into the dsl table; proposed deletions listed for Sam).

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-10 | duplicate / weak assertion | 36 functions, about 330 lines; 20 cannot tell one error from another | section 5 | Table with named subtests; expected field and message per error row | `dsl_test.go` | Low; keep every old name as a subtest name |
| AN-11 | duplicate | 43 functions, about 450 lines | section 5 | Table, or golden SQL | `dsl_test.go`, `where_golden_test.go`, `testdata/where.golden` | Low; a golden rewrite is a deliberate update with `-update-where-golden` and must be reviewed line by line |
| AN-12 | visibility | 15 tests | section 5 | `t.Run` per row | the listed files | Low |

Time cost of every finding here is nil; they are ranked below the performance findings of the area.

## 8. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-dsl-tables | AN-10, AN-11, AN-12, AN-13 | `internal/alert/dsl/*_test.go`, `internal/alert/postfilter_test.go` | No |
