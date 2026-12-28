# Inventory: `internal/check`

Area `alert-notify`. Audited commit `36c52358`. Static analysis plus the baseline log `baseline/internal-check.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 13 (7,529 lines) | `ls internal/check/*_test.go`; `wc -l internal/check/*_test.go` |
| Top-level tests | 121 | `INV --summary --format md internal/check` |
| Test cases including subtests | 801 | `TTR B/internal-check.jsonl` (`summary.md`, "cases") |
| `t.Parallel` at top level | 120; serial 1 (`TestEvaluateItemOverLimitGroupsNoRows`, `evaluate_test.go:2059`: `testing.AllocsPerRun` measures the whole process, so it must not run in parallel) | `INV --summary` |
| `NewTestDB`, `SeedCorpus`, `Setenv`, `Sleep`, `httptest` | 0 each | `INV --summary` |

## 2. Time

Package elapsed 6.96 s; run window 5.76 s; summed test time 9.44 s (`TTR`). Two tests make the whole window:

| s | Test | What it does |
|---|---|---|
| 5.75 | `TestCNAOrdersNeverPlaceADottedNumberBelowNumericOrder` (`cpe_below_test.go:521`) | 592 generated versions, every ordered pair (350,464) under six version orders: about 2.1 million comparisons in one goroutine |
| 2.98 | `TestEvaluateLeavingOutRowsBelowChangesNoAnswer` (`cpe_below_test.go:449`) | Full evaluation twice per request and CVE chunk, results compared with `reflect.DeepEqual` |

Every other test takes 0.08 s or less. Under `-race` in CI these two are likely several times slower; the CI logs hold only whole-job durations, so this is not measured.

## 3. Fakes and helpers

Package-local builders (`rowsFor`, `parseItems`, `feedsWith`, `runWith`, `equivalenceCVEs`, `equivalenceRequests`). No fakes of external systems. Nothing duplicates `internal/testutil`.

## 4. Tests that cannot fail

None found.

## 5. Duplicates

Loops over table rows without `t.Run`, rows invisible in the log: `TestCPEProductKey` (`cpe_test.go:441`), `TestFixMajor` (`fix_test.go:339`), `TestSplitCPE` (`input_test.go:322`), `TestParseProductValueAccepts` (`input_test.go:351`), `TestParseProductValueRefuses` (`input_test.go:387`), `TestNextPrefix` (`keys_test.go:263`), `TestIsOtherProduct` (`names_test.go:327`). Command in `inventory-alert-notify-small.md`, section "Commands".

No copy-pasted test functions found: the 43 `TestEvaluate*` tests differ in setup and assertions.

## 6. Placement

None.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-14 | performance | about 5 s of the 5.8 s package window | `cpe_below_test.go:521` | Partition the outer version slice into parallel subtests (for example eight, named by range), each comparing its rows against every version under all six orders, so `NumericOrder` still runs once per pair (Astra: splitting by order instead repeats it six times). Same pairs, same assertions; the per-order "compared no pair" counts are summed after the subtests, and `custom` and `""` keep separate counts although they share an implementation (`cna.go:88-101`) | `cpe_below_test.go` | Low: no case removed; subtest names are new and are listed in the PR |
| AN-15 | performance | about 3 s, overlapped by AN-14 today | `cpe_below_test.go:449` | Parallel subtest per request set, totals summed after `t.Run` groups finish (a parent with a non-parallel group wrapper) | `cpe_below_test.go` | Low-medium: the summed totals assertions must still see every chunk |
| AN-16 | visibility | 7 tests | section 5 | `t.Run` per row. `TestEvaluateItemOverLimitGroupsNoRows` stays serial: it calls `testing.AllocsPerRun`, which counts the whole process and panics in a parallel test (`evaluate_test.go:2058-2059`) | `cpe_test.go`, `fix_test.go`, `input_test.go`, `keys_test.go`, `names_test.go`, `evaluate_test.go` | Low |

## 8. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-check | AN-14, AN-15, AN-16 | `internal/check/*_test.go` listed above | No |
