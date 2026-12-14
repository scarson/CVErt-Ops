# Inventory: `internal/merge`

Area `store-data`. Audited commit `origin/dev` at `36c52358`. Commands run from the repository root. Finding IDs use the area prefix `SD`, numbered across the area's inventory files.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 20 | `ls internal/merge/*_test.go \| wc -l` |
| Top-level tests | 209 (210 `func Test` including `TestMain`) | lines before `ok .../internal/merge` in `baseline/go-test-list.txt`; `grep -hcE '^func Test' internal/merge/*_test.go \| awk '{s+=$1}END{print s}'` |
| Test cases including subtests | 351 (331 leaf, 20 parents) | baseline log, `test-timing-report` |
| `NewTestDB(` call sites | 79 in 10 files (`pipeline_integration_test.go` 30, `version_ranges_integration_test.go` 11, `late_binding_integration_test.go` 9, `range_data_integration_test.go` 9, `fix_first_seen_integration_test.go` 7, `reindex_integration_test.go` 5, `kev_fields_integration_test.go` 3, `vendor_enrichment_integration_test.go` 3, `match_inputs_integration_test.go` 1, `material_hash_golden_test.go` 1) | `grep -c 'NewTestDB(' internal/merge/*_test.go \| grep -v ':0'` |
| `SeedCorpus(` | 2: `material_hash_golden_test.go:27`, `range_data_integration_test.go:102` | `grep -n 'SeedCorpus(' internal/merge/*_test.go` |
| `GoldenPatch(` / `GoldenAdvisory(` | 12 (`version_ranges_integration_test.go` 7, `kev_fields_integration_test.go` 3, `fix_first_seen_integration_test.go` 2) | `grep -n 'GoldenPatch\|GoldenAdvisory' internal/merge/*_test.go` |
| `t.Parallel()` calls | 227 | `grep -hc 't.Parallel()' internal/merge/*_test.go \| awk '{s+=$1}END{print s}'` |
| Serial top-level tests | 16 (list below) | the `awk` per-function command in `inventory-internal-store.md` section 1.1, run on `internal/merge/*_test.go` |
| `t.Setenv` / `CaptureDefaultLog` | 0 / 1 (`pipeline_integration_test.go:671`) | `grep -n 'Setenv\|CaptureDefaultLog' internal/merge/*_test.go` |
| `time.Sleep` | 1: `reindex_integration_test.go:256` (20 ms poll in `waitForAdvisoryWaiters`) | `grep -n time.Sleep internal/merge/*_test.go` |
| `httptest`, extra containers | 0, 0 | |
| Assertion style | stdlib only in all 20 files | `grep -l stretchr internal/merge/*_test.go \| wc -l` prints 0 |

### 1.1 Serial top-level tests

| Test | Why serial | DB |
|---|---|---|
| `TestMaterialHash_GoldenCorpusMatchesPins` (`material_hash_golden_test.go:49`) | `SeedCorpus` calls `t.Setenv` | yes, whole corpus needed (pins every CVE's hash) |
| `TestSeedCorpus_StoresOnlyCanonicalEcosystems` (`range_data_integration_test.go:100`) | `SeedCorpus` | yes, whole corpus needed (no row may use a GHSA ecosystem spelling) |
| `TestIngest_LongPackageNameIsLeftOut` (`pipeline_integration_test.go:670`) | `CaptureDefaultLog`; required | yes |
| `TestResolve_PrioritySlicesNotCorrupted` (`resolve_test.go:1078`) | none found; pure function test of global slices | no |
| 6 tests in `version_ranges_integration_test.go` that call `GoldenPatch(t, "nvd", ...)` (`:31`, `:62`, `:145`, `:193`, `:288`, `:327`) | `GoldenPatch("nvd")` reaches `t.Setenv("NVD_API_KEY")` (`internal/testutil/seedcorpus.go:184`) | yes |
| 6 tests in the same file that use no NVD golden patch (`:86 TestIngest_RemovesRepeatedEntriesAndStaysStableOnRemerge`, `:118 TestIngest_RecomputesRangesFromSources`, `:254 TestIngest_LongCNAValuesFitTheCheckIndexes`, `:302 TestIngest_CNAAffectedWithoutVersionsStoresEmptyArray`, `:371 TestIngest_MigrateCVEPK_MovesRangeRows`, `:401 TestIngest_MigrateCVEPK_TargetExists_RemovesOldRangeRows`) | none found | yes |

Command for the NVD split: `awk '/^func Test/{name=$2; g=""} /GoldenPatch\(t, "?[a-z.]+/{match($0,/GoldenPatch\(t, [^,]+/); g=g" "substr($0,RSTART+13,RLENGTH-13)} /^}/{if(name!="") print name": "g; name=""}' internal/merge/version_ranges_integration_test.go`. Two of the six "nvd" tests take the source from a table (`source`, `tc.source`) whose rows include `"nvd"`.

### 1.2 What each `SeedCorpus` caller needs

Classification as in `inventory-internal-alert.md` (AN-1 detail). The package has two `SeedCorpus` callers (`grep -n 'SeedCorpus(' internal/merge/*_test.go`); the third serial test the orchestrator's count grouped with them is the block of `version_ranges` tests that run serially because `GoldenPatch("nvd")` sets the NVD key (section 1.1), not a corpus caller.

| Test | s (baseline) | Asserts | Writes corpus | Needs | Proposal |
|---|---|---|---|---|---|
| `TestMaterialHash_GoldenCorpusMatchesPins` (`material_hash_golden_test.go:49-78`, through `goldenCorpusHashes` `:24-47`) | 19.6 (includes container start) | Every corpus CVE's stored `material_hash` equals its pin in `testdata/golden_material_hashes.json`, and the pin set matches the corpus | No (reads `cves` only) | Direct ingestion through the merge pipeline: the hashes are what the pipeline computes, so the merge is under test. Keep the pin-regeneration path. | Ingest directly. A template built by the same `SeedCorpus` in the same test binary would run the same merge code, so reading a clone would test the same thing; that is the orchestrator's call. Either way, parallel once `SeedCorpus` stops calling `t.Setenv`. |
| `TestSeedCorpus_StoresOnlyCanonicalEcosystems` (`range_data_integration_test.go:100-125`) | 13.2 | No `cve_affected_packages` row uses a GHSA ecosystem spelling; CVE-2021-42771 has exactly one ecosystem value, `PyPI` | No | Direct ingestion: it checks what the merge stores from every feed's spelling | As above. If both keep direct ingestion, one seed per test binary shared by the two (the same template mechanism, built in this package) still halves the cost. |

Neither test fits targeted CVEs: both assert over the whole corpus.

## 2. Time

Wall-clock in the orchestrator's table (`per-package.tsv`, build included; serial baseline of the whole suite 965 s): internal/merge 40 s. The run is close to serial (2.08 tests in flight on average) because the two `SeedCorpus` tests and the twelve `version_ranges` tests run one at a time before any parallel test resumes, and the parallel phase is only about 2 s.

From `baseline/internal-merge.jsonl`, read with `test-timing-report --out <dir> --top 30 baseline/internal-merge.jsonl` (report kept under `runs/store-data/baseline-report/merge/`).

| What | Value |
|---|---|
| Package elapsed | 38.1 s |
| Run window | 37.4 s; summed test time 77.9 s; 2.1 tests in flight on average |
| Time with exactly one test in flight | 35.5 s: the serial phase is nearly the whole run |
| Serial phase | `TestMaterialHash_GoldenCorpusMatchesPins` 19.55 s (container start, template migration and one `SeedCorpus`), `TestSeedCorpus_StoresOnlyCanonicalEcosystems` 13.15 s (one `SeedCorpus`), then the 12 serial `version_ranges` tests, about 2.7 s together |
| Parallel phase | about 2 s for 195 top-level tests |

Per-feed times inside `TestSeedCorpus_StoresOnlyCanonicalEcosystems`, from its log lines: NVD 1.30 s (29 patches), MITRE 1.27 s (39), GHSA 0.77 s (12), OSV 3.26 s (68), KEV 0.76 s (10), MSRC 3.12 s (3 patches, 3 s of it the 1 s limiter), Red Hat 2.63 s (5 patches, 2.5 s of it the 500 ms limiter), EPSS 0.01 s (21 scores). Command: `grep -o '"Time":"[^"]*","Action":"output","Package":"[^"]*","Test":"TestSeedCorpus_StoresOnlyCanonicalEcosystems","Output":"[^"]*SeedCorpus[^"]*' baseline/internal-merge.jsonl`.

Slowest leaf tests: the two `SeedCorpus` tests above, then `TestIngest_OSVAdvisoriesAllSurviveInAnyOrder` 1.99 s (six databases, one per permutation, `range_data_integration_test.go:57-95`), `TestRebuildSearchIndex_WaitsForMergeLock` 1.75 s, `TestRebuildSearchIndex_RetriesBatchAfterDeadlock` 1.67 s (waits for Postgres's 1 s `deadlock_timeout`, `reindex_integration_test.go:140-215`), `TestIngest_StoredRowsDoNotDependOnSourceOrder` 1.02 s; everything else is under 1 s.

## 3. Fakes and helpers

No HTTP, LLM, OIDC or mail fakes.

| Helper | Where | Duplicates |
|---|---|---|
| `mustIngest` | `range_data_integration_test.go:15` (46 calls in 3 files, definition included) | `ingestOrFatal`, `match_inputs_integration_test.go:54`, same body in the same package (11 calls in 2 files; `grep -c "mustIngest(\|ingestOrFatal(" internal/merge/*_test.go`). Outside: `ingestPatch` (`internal/store/check_test.go:32`, 42 calls) and `ingestFixStatusPatch` (`internal/store/fix_status_test.go:20`, 11 calls) do the same with the arguments in another order. Inline `merge.Ingest(` + `t.Fatalf` in tests: 73 here, 53 `internal/alert`, 12 `internal/api`, 10 `internal/store` (`grep -rn 'merge.Ingest(' --include=*_test.go internal migrations \| grep -v 'func ' \| cut -d: -f1 \| xargs -n1 dirname \| sort \| uniq -c`). |
| `countRows` | `version_ranges_integration_test.go:20` | `internal/alert/dryrun_unsaved_rule_test.go:18` has the same name and a different predicate; not a duplicate |
| `strPtr`, `boolPtr` | `resolve_test.go:56,62` | `new(expr)` (Go 1.26) |
| `waitForAdvisoryWaiters` | `reindex_integration_test.go` (polls `pg_locks` every 20 ms) | close to `TestDB.WaitForLockWait` (polls `pg_stat_activity`); it waits for N waiters on one advisory key, which `WaitForLockWait` cannot express. Keep. |

## 4. Tests that cannot fail

None found that assert only their own fake. `TestResolve_PrioritySlicesNotCorrupted` is serial and pure; it checks global state, so leaving it serial is harmless.

## 5. Duplicates

- `mustIngest` and `ingestOrFatal` (section 3): one function written twice in one package.
- `TestIngest_OSVAdvisoriesAllSurviveInAnyOrder` loops over six permutations without `t.Run` (`range_data_integration_test.go:57-95`): a lost permutation keeps the test name.

## 6. Placement

None found. The `GoldenPatch` callers here verify merge behaviour on real records, which is the merge package's job.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| SD-30 | performance | about 28.5 s of the 38.1 s package: two serial `SeedCorpus` runs (19.55 s including container start, 13.15 s) | section 2 | H-1 (corpus seeded once per binary into a template, no `t.Setenv`), then make both tests parallel readers of one corpus database. Expected package time: container start plus one seed plus the parallel phase, about 18 to 20 s; less if H-1 fetches feeds concurrently. | `material_hash_golden_test.go`, `range_data_integration_test.go` | Low: both only read |
| SD-31 | performance | about 2.7 s serial: 12 `version_ranges` tests | section 1.1 | 6 tests: add `t.Parallel()` now (no reason found). The other 6: after H-1 removes `t.Setenv` from `GoldenPatch`. | `version_ranges_integration_test.go` | Low; check each for shared state before the change |
| SD-32 | duplicate / helper | 2 copies in this package, 2 in `internal/store`, 158 inline `merge.Ingest` calls in tests repo-wide (some need the returned error or run in goroutines, e.g. `late_binding_integration_test.go:199-200`, so the number of eligible replacements is lower and not counted) | section 3 | Now, without a helper: delete `ingestOrFatal` and call `mustIngest` (11 calls in `kev_fields_integration_test.go` and `match_inputs_integration_test.go`). Later: `TestDB.MustIngest` (H-6), adopted in a last wave after the other units of `internal/merge` and `internal/store` have merged, because it touches most of their files | `kev_fields_integration_test.go`, `match_inputs_integration_test.go` (now) | Low |
| SD-33 | performance | about 1.5 s of summed time: five extra databases in one test | `range_data_integration_test.go:57-95` | One database, each permutation a named subtest with its own CVE ID **and its own source IDs** (`GHSA-a`, `PYSEC-b` and the bare advisory's ID): an advisory ID already bound to another CVE is moved by `bindAdvisoryToCVE` (`pipeline.go:512-556`), so new CVE IDs alone would let the permutations interfere. Keep the comparison of the six `material_hash` values; source IDs are not hash inputs (`hash.go:26-51`). | `range_data_integration_test.go` | Medium: a break test must show a permutation-dependent hash still fails |
| SD-34 | performance | about 0.9 s inside one test; no package saving shown, because the test already ends before the other parallel tests | `reindex_integration_test.go:140-215` | Not proposed. `ALTER DATABASE ... SET deadlock_timeout` reaches only sessions opened afterwards, and the rebuild uses the already-open pool (`reindex.go:42,81`); a dedicated pool would be needed, for a test recorded flaky once (implementation-log 2026-11-08T2340Z). | none | n/a |
| SD-35 | helper | 2 helpers | `resolve_test.go:56,62` | `new(expr)` | `resolve_test.go` | Low |

## 8. Proposed fix units

Waves as in `inventory-internal-store.md` section 8: no two units of one wave share a file.

| Unit | Wave | Findings | Files | Depends on |
|---|---|---|---|---|
| U-merge-1 "one ingest helper in merge tests, pointer helpers" | 1 | SD-32 (the in-package part), SD-35 | `kev_fields_integration_test.go`, `match_inputs_integration_test.go`, `resolve_test.go` | nothing |
| U-merge-2 "merge corpus and range tests run in parallel" | 2 | SD-30, SD-31, SD-33 | `material_hash_golden_test.go`, `range_data_integration_test.go`, `version_ranges_integration_test.go` | H-1. If H-1 is late, the six `version_ranges` tests without NVD and SD-33 can go in wave 1 as their own unit, and this unit keeps the rest. |
| (last wave) H-6 adoption | 3 | rest of SD-32 | the files of `internal/merge` and `internal/store` that call a local ingest helper | H-6; after every other unit in the two packages |
