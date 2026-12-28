# Inventory: `internal/alert`

Area `alert-notify`. Audited commit `36c52358` (`origin/dev`, merge of PR #324). Static analysis plus the orchestrator's baseline log `baseline/internal-alert.jsonl` (one `go test -json` run of this package alone, 2026-12-14 06:43-06:49 UTC). No test was run for this inventory.

Tools used below:

- `INV` = `/c/Users/Sam/.local/share/toolsmith/tools/bin/go-test-inventory` (static, go/ast; excludes files whose build constraint is not met, so the `keptingest` files are left out).
- `TTR` = `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-timing-report --kind go` over the baseline log; `tests.tsv`, `packages.tsv` and `summary.md` are its outputs.
- `B` = `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline`.

Out of scope and not inventoried: `kept_ingest_activation_test.go` and `kept_ingest_measure_test.go` (build tag `keptingest`; they read the kept full-ingest database). They exist; nothing below counts them.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files in the default build | 25 (plus 2 excluded by `//go:build keptingest`) | `INV --summary --format md internal/alert` (rows `test_files`, `excluded_files`) |
| Top-level tests | 124 | same (`tests`); `go test -list` in `B/go-test-list.txt` agrees |
| Test cases including subtests | 259 (234 leaves, 25 parents) | `TTR B/internal-alert.jsonl` (`summary.md`, "cases") |
| `t.Parallel` at top level | 32 of 124; 92 serial | `INV --summary` (`tests_parallel_yes`, `tests_parallel_no`) |
| `NewTestDB(` call sites | 83 direct, 25 more through `newRecheckFixture` (7 tests) and `newResolutionFixture` (17 tests) | `INV --summary` ("call totals", "test helpers") |
| `SeedCorpus(` call sites | 9, all in serial tests | `INV --summary`; `grep -n 'SeedCorpus(' internal/alert/*_test.go` |
| `merge.Ingest` call sites | 20 | `INV --summary` (`Ingest`) |
| `t.Setenv` / `CaptureDefaultLog` | 0 / 0 in this package. `SeedCorpus` and `GoldenPatch(t, "nvd", ...)` call `t.Setenv("NVD_API_KEY")` inside `internal/testutil` (`internal/testutil/seedcorpus.go:184`), which makes their 11 callers serial | `grep -n 'Setenv' internal/testutil/seedcorpus.go` |
| `time.Sleep` | 1 (`evaluator_test.go:1461`, 10 ms) | `INV --summary` (`Sleep`) |
| `httptest` servers, extra containers | 0 in this package (the corpus helpers start 8 `httptest` servers per `SeedCorpus` call inside `internal/testutil`) | `INV --summary` (`NewServer`) |
| Raw-SQL CVE inserts | 62 call sites in 3 files: `evaluator_test.go` 58 (`insertCVE`, `insertCVEWithEPSS`, `bulkInsertCVEs`, defined at lines 87, 214, 340), `activation_page_test.go` 2 (line 68), `kev_fields_test.go` 2 (`tdb.SeedTestCVE`, lines 32-33) | `grep -cE 'insertCVE\(\|insertCVEWithEPSS\(\|bulkInsertCVEs\(\|SeedTestCVE\(\|INSERT INTO cves' internal/alert/*_test.go` |

### Serial tests and why

`INV --summary` lists the 92. Grouped by reason (reasons read from the code):

| Reason | Tests | Must stay serial? |
|---|---|---|
| `SeedCorpus` calls `t.Setenv` | `TestDryRunLookback_SeededCorpus`, `TestDryRunRule_OtherOrgWatchlistMatchesNothing`, `TestDryRunRule_UnsavedRuleWritesNoAlertEvents`, `TestKEVFields_SeededCorpus`, `TestProductMatch_CandidateFormEqualsRangeForm`, `TestProductMatch_SeededCorpus`, `TestProductMatch_SameAnswerOnEveryPath`, `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed`, `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` | Only while `SeedCorpus` sets an environment variable (finding AN-1, helper request H1) |
| `GoldenPatch(t, "nvd", ...)` calls `t.Setenv` | `TestProductMatch_AcceptanceCNAThenNVD`, `TestEvaluatorRealtime_CPEWatchlistMatchesRunningOnPlatforms` | Same |
| Reads a process-wide Prometheus counter as a before/after delta | `TestDryRun_CandidateCapFailClosed` (`evaluator_test.go:1340`), `TestStaleSuspensionHint_FallbackRecordsEachMatch` (`org_suspension_test.go:523`), `TestResolutionNotification_RecordErrorAfterResolveErrorStopsTheRule` (`resolution_notification_test.go:484`) | Yes. Serial top-level tests finish before parallel ones resume, so these deltas are exact only while they stay serial |
| No reason found | the other 78: 60 DB tests in `evaluator_test.go`, `activation_page_test.go`, `late_binding_test.go`, `reopen_event_test.go`, `org_suspension_test.go` (6), `resolution_notification_test.go` (9), `retracted_cve_test.go`, `match_inputs_recheck_test.go:344`; and 18 pure-unit tests (`lookback_test.go`, `postfilter_test.go`, `TestRuleCache_*`, `TestNew_SetsTheDryRunStatementTimeout`) | No (finding AN-3) |

## 2. Time

From `TTR B/internal-alert.jsonl` (`summary.md`, `packages.tsv`, `tests.tsv`):

- Package elapsed 349.5 s; run window 348.3 s; summed test time 367.8 s (1.06x). Mean tests in flight 0.71; 229.5 s with exactly one test in flight and 117.6 s with none. The "none" time is parent tests' own setup before their first subtest starts (exclusive parent time 120.0 s): almost all of it is `SeedCorpus` and the candidate-cap fixtures.
- 2026-11-03 the package took 107 s alone (`docs/testing/testcontainers-leftover-containers.md`). The tests that dominate today's figure were added since or grew.
- Container start and template migration fall inside the first test, `TestEvaluateActivation_WritesEachPageOnce` (11.72 s, starts at 0.01 s).
- Serial tests: 92, summed elapsed 346.1 s (inclusive of subtests; `tests.tsv` column `elapsed_s`) of the 348.3 s window. Parallel top-level tests: 32; their running time is under 1 s each once resumed (the raw `Elapsed` of the slowest is 2.2 s, which includes time paused).
- Serial tests other than the 15 that took 5 s or more: 77, summed 21.6 s.

Slowest 20 top-level tests (seconds, from `tests.tsv`, rows where `test == top_test`):

| s | Test | Why |
|---|---|---|
| 41.60 | `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap` | 5,100 single-row raw inserts, then 5,100 events |
| 36.50 | `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | `SeedCorpus` (36.5 s before its first subtest) |
| 31.08 | `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` | 5,100 raw inserts, 5,100 events |
| 30.46 | `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` | `SeedCorpus` |
| 29.47 | `TestDryRunLookback_CandidateCap` | 5,002 `merge.Ingest` calls |
| 26.13 | `TestProductMatch_SameAnswerOnEveryPath` | `SeedCorpus` + 11 merges |
| 24.03 | `TestDryRunLookback_SeededCorpus` | `SeedCorpus` |
| 15.52 | `TestKEVFields_SeededCorpus` | `SeedCorpus` |
| 15.36 | `TestProductMatch_CandidateFormEqualsRangeForm` | `SeedCorpus` + 19 merges |
| 14.10 | `TestProductMatch_SeededCorpus` | `SeedCorpus` |
| 14.07 | `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | `SeedCorpus` |
| 13.92 | `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` | `SeedCorpus` |
| 12.26 | `TestDryRun_CandidateCapFailClosed` | 5,100 raw inserts |
| 11.72 | `TestEvaluateActivation_WritesEachPageOnce` | container start + template migration (first test) |
| 6.58 | `TestEvaluateBatch_PaginatesMultiplePages` | 1,050 single-row raw inserts |
| 1.23 | `TestEvaluateBatch_PersistentRuleErrorAdvancesCursorAfterCap` | |
| 1.13 | `TestEvaluatorActivation_KeysetPagination` | |
| 0.92 | `TestKEVFields_DateComparisons` | |
| 0.83 | `TestWatchlistCVE_RemovedCVEStopsMatching` | |
| 0.81 | `TestWatchlistCVE_EPSSOnlyRule` | |

Totals: the 9 `SeedCorpus` tests 190.1 s; the 4 candidate-cap tests 114.4 s. Together 304.5 s, 87% of the window. The orchestrator's per-package table gives 357 s wall for this package (349.5 s elapsed plus the test binary build).

### Where one `SeedCorpus` call spends its time

`SeedCorpus` logs one line per feed (`internal/testutil/seedcorpus.go:87`), so the baseline log timestamps split the call. Command: `grep '"Test":"<name>"' B/internal-alert.jsonl | grep SeedCorpus`, reading the `Time` field.

| Feed (patches) | `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded`, 00:49 | `TestDryRunRule_OtherOrgWatchlistMatchesNothing`, 00:44 | Real rate-limit waits inside it |
|---|---|---|---|
| NVD (29) | 1.39 s | 4.83 s | none (one page; burst of 1) |
| MITRE (39) | 1.42 s | 4.76 s | none (one zip) |
| GHSA (12) | 0.85 s | 3.04 s | none (one page) |
| OSV (68) | 3.49 s | 10.73 s | at most 1 s (`internal/feed/osv/adapter.go:86,94`; each limiter has a burst of 1 and is used once or twice); the 68 merges are most of it |
| KEV (10) | 0.82 s | 6.78 s | none |
| MSRC (3) | 3.12 s | 3.45 s | about 3 s (`internal/feed/msrc/adapter.go:67`, one request per second: `changes.csv` and three CSAF documents) |
| Red Hat (5) | 2.62 s | 2.74 s | about 2.5 s (`internal/feed/redhat/adapter.go:69`, 500 ms per request: the list and five details) |
| EPSS | 0.01 s | 0.03 s | none |
| Total | 13.73 s | 36.33 s | about 5.5-6.5 s |

So a seed on a quiet database is about 5.5-6.5 s of adapter rate-limit waits and about 7-8 s of 166 merges. The same seed took 36.3 s and 30.3 s (`TestDryRunRule_UnsavedRuleWritesNoAlertEvents`) when it ran in the 70 s after `TestDryRunLookback_CandidateCap` ended (the two tests that ran next): every merge-heavy feed was three to eight times slower, while the rate-limited feeds were not. The database was still busy after the 5,002-merge test (the cleanup `DROP DATABASE ... WITH (FORCE)` of a large clone and the write-back that follows are the likely cause; the log cannot show which). The candidate-cap fixtures therefore cost about 39 s more than their own 114 s, in the two tests that follow them.

### Idle gaps (no test in flight)

From `timing-report/internal-alert/gaps.tsv` (the orchestrator's copy of the same `TTR` output). Each gap is a serial parent test's own setup before its first subtest starts; the timing report does not count a parent as running in that span.

| Start s | Length s | Parent test | What runs in the gap |
|---|---|---|---|
| 65.9 | 36.5 | `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | `SeedCorpus` (36.3 s, slowed by the preceding cap test), then the owner org's dry-run |
| 285.6 | 26.1 | `TestProductMatch_SameAnswerOnEveryPath` | `SeedCorpus` plus 11 merges of package fixtures, before the first rule subtest |
| 12.2 | 24.0 | `TestDryRunLookback_SeededCorpus` | `SeedCorpus` (the first seed of the run, on a fresh container) and the corpus reads that set up the window |
| 255.0 | 15.3 | `TestProductMatch_CandidateFormEqualsRangeForm` | `SeedCorpus` plus 19 merges |
| 317.5 | 14.1 | `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | `SeedCorpus`, then the batch run before the two subtests |
| 135.9 | 0.5 | `TestEvaluatorSweepZombieActivations` | its own setup |

All 116.4 s of gaps are `SeedCorpus` and fixture setup inside serial parents. No gap is a serial test waiting on a parallel one: the 32 parallel tests run only after all 92 serial tests have finished (Go pauses a parallel top-level test until the serial ones are done), and they then take about 1 s together.

### Cheapest change that keeps every case, per slow test

| Test | s | Cheapest change | Finding |
|---|---|---|---|
| `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap` | 41.6 | Cap as an `Evaluator` field with a test setter; 3 CVEs with cap and chunk size 2 | AN-2 |
| `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | 36.5 | Three targeted CVEs through `merge.Ingest`; parallel | AN-1 |
| `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` | 31.1 | As the batch cap test, with EPSS scores applied through the EPSS adapter | AN-2 |
| `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` | 30.5 | Three targeted CVEs; parallel | AN-1 |
| `TestDryRunLookback_CandidateCap` | 29.5 | Cap 2; four CVEs at -1, -100, +10 and -300 days | AN-2 |
| `TestProductMatch_SameAnswerOnEveryPath` | 26.1 | Clone of a seeded template (H1); still adds its 11 merges | AN-1, H1 |
| `TestDryRunLookback_SeededCorpus` | 24.0 | Clone of a seeded template | AN-1, H1 |
| `TestKEVFields_SeededCorpus` | 15.5 | Clone of a seeded template | AN-1, H1 |
| `TestProductMatch_CandidateFormEqualsRangeForm` | 15.4 | Clone of a seeded template | AN-1, H1 |
| `TestProductMatch_SeededCorpus` | 14.1 | Three golden CVEs through `GoldenPatch` | AN-1 |
| `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | 14.1 | Two targeted CVEs; parallel | AN-1 |
| `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` | 13.9 | Two targeted CVEs with the file's own helpers; parallel | AN-1 |
| `TestDryRun_CandidateCapFailClosed` | 12.3 | Cap 2; three CVEs. Stays serial (reads a process-wide counter) | AN-2 |
| `TestEvaluateBatch_PaginatesMultiplePages` | 6.6 | Seed 1,050 CVEs concurrently through `merge.Ingest` (H2), or a page-size setter | AN-4 |

If the cap setter is not approved, the cap tests can still drop the 5,100 single-row inserts for set-based seeding, but that keeps fabricated `material_hash` values; the merge path with 5,000+ CVEs stays near 30 s.

## 3. Fakes and helpers

| Helper / fake | Where | Users | Note |
|---|---|---|---|
| `createTestOrg` (raw `INSERT INTO organizations`) | `evaluator_test.go:73` | 62 call sites | `testutil.MustCreateOrg` (store method) does the same job and is used 4 times in this package. Two ways to make an org |
| Evaluator constructors | `newTestEvaluator` `evaluator_test.go:64`, `newLoggedEvaluator` `:2263`, `newAppRoleEvaluator` `dryrun_lookback_test.go:397`, `newCandidateScanEvaluator` `batch_candidates_test.go:62` | | Four constructors differ only in logger and pool; acceptable, each is named for its difference |
| `insertCVE`, `insertCVEWithEPSS`, `bulkInsertCVEs` | `evaluator_test.go:87,214,340` | 58 sites | Raw SQL with fabricated `material_hash` values (`"hash001"`, `"bulkhash-..."`). Forbidden by `dev/testing-pitfalls.md` section 7 ("Test data must flow through production code paths") and section 9 |
| `ingestPublished`, `ingestKEVListing`, `ingestSeverityChange`, `applyEPSSScore`, `ageCorpus` | `watchlist_cve_test.go:100-163` | watchlist tests | Merge-pipeline builders that the raw-SQL tests and two `SeedCorpus` tests could use |
| `ingestScoredCVEs` | `dryrun_lookback_test.go:261` | 1 test | Concurrent `merge.Ingest` loop, 8 workers |
| `mockDispatcher`, `failingDispatcher`, `eventRecordFailingStore` | `evaluator_test.go:904,1681,2245` | | Fakes of interfaces the evaluator calls; they record calls, the tests assert on database state as well. Fine |
| Delivery claim loops | none in this package | | |

`internal/testutil` helpers this package could use and does not: `MustCreateOrg` (62 raw org inserts). `ClaimUntilDeliveriesAttempted` is not relevant here.

## 4. Tests that cannot fail, or pass a broken implementation

| Test | Problem |
|---|---|
| `TestRuleCache_GetSetEvict`, `TestRuleCache_ConcurrentAccess`, `TestRuleCache_ConcurrentEvict`, `TestRuleCache_EvictOnlyTargetRule`, `TestRuleCache_EvictMultipleVersions` (`evaluator_test.go:33,1747,1775,1807,1827`) | Every `Set` stores a nil `*dsl.CompiledRule` (lines 43, 1762, 1781, 1812-1813, 1832-1834), and the tests check only the `ok` result of `Get`. A cache that returns another key's rule, or always nil, passes. Earlier review finding "RuleCache tested with a nil rule": **open** |
| Evaluator tests on raw-SQL CVEs (58 sites) | Rows have no `cve_sources`, `cve_affected_packages` or real `material_hash`. Any evaluator change that joins child tables would pass here and fail in production. Earlier review finding "evaluator tests seeding CVEs with raw SQL and fake material_hash values": **open** |

No test here asserts only what its own fake returned.

## 5. Duplicates

- `TestDryRun_CandidateCapFailClosed` (`evaluator_test.go:1323`) and the whole-corpus checks in `TestDryRunLookback_CandidateCap` (`dryrun_lookback_test.go:305`, `checkWholeCorpus`) both prove that a dry-run over more than the cap returns partial with `CandidatesEvaluated` = 5,001 and no matches. Different inputs (raw rows vs merges); the first also checks the Prometheus counter. Not identical; no deletion proposed. A shared cap knob (AN-2) makes both cheap.
- Loops over table rows without `t.Run`: `TestKEVFields_DateComparisons` (`kev_fields_test.go:19`), `TestKEVFields_SeededCorpus` (`kev_fields_test.go:136`, 3 rows). The rows are not visible in the log.

## 6. Placement

None found. The `SeedCorpus` tests exercise store DSL queries through the evaluator, which is the behaviour under test here.

## 7. Findings

Costs are seconds of baseline wall-clock for this package. Classification of the `SeedCorpus` callers was done independently by this session and by Astra (`codex-collab` session `cvert-testaudit-alert-notify`, turn 1); the table records where they differ.

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-1 | performance | 191.8 s (9 serial tests, inclusive elapsed); the five targeted replacements hold 109.1 s, most of it recoverable; the four kept callers (82.7 s) drop to one template seed per binary | See table AN-1 below | Five tests: replace `SeedCorpus` with two or three CVEs through `merge.Ingest` (hand-crafted patches, or `GoldenPatch` where provenance matters) and make them parallel. Four tests: clone a seeded corpus template (helper request H1, `infra`) | `dryrun_lookback_test.go`, `dryrun_unsaved_rule_test.go`, `product_match_test.go`, `stored_conditions_test.go`, `watchlist_cve_test.go`, `kev_fields_test.go`, `product_candidate_form_test.go` | Medium: each replacement must keep a negative control (a CVE the rule must not match) so the exact-set assertions cannot pass on a smaller universe |
| AN-2 | performance | 114.4 s (4 serial tests) | `evaluator_test.go:1323,1370,1401` (5,100 single-row raw inserts each, 11 transactions); `dryrun_lookback_test.go:305` (5,002 merges); the cap is the constant `candidateCap = 5000` (`evaluator.go:29`), used for the SQL `LIMIT` (`:877`), the overflow check (`:831`), the reported count (`:497`) and the chunk size (`:90`); there is no knob | Make the cap a field of `Evaluator`, set from `candidateCap` in `New`, with a test-only setter in `export_test.go` beside `SetChunkSize`; tests use a cap of 2 or 3 and 3-4 CVEs through `merge.Ingest`. Keep one assertion that `New` sets 5,000. **Production change: needs the orchestrator's decision** (precedent: `SetChunkSize`, `SetDryRunTimeoutMS`). Without it, the only saving is a set-based insert, which keeps the raw-SQL pattern | `evaluator.go`, `lookback.go` (shares the query functions), `export_test.go`, `evaluator_test.go`, `dryrun_lookback_test.go` | Medium-high: the cap is the fail-closed guard for regex rules. Every use must read the field, and the batch/EPSS tests must set cap and chunk size together, or they pass unchunked (Astra) |
| AN-3 | performance | up to about 20 s (78 serial tests with no reason; all 77 serial tests under 5 s sum to 21.6 s). `TestDryRunLookback_CandidateCap` is one of the 78; it moves with U-alert-cap | `INV --summary` serial list; no `Setenv`, log capture or shared state in them | Add `t.Parallel()` to the 60 DB tests and 18 unit tests with no reason to be serial. Leave the three Prometheus-delta tests serial | `evaluator_test.go`, `activation_page_test.go`, `late_binding_test.go`, `reopen_event_test.go`, `org_suspension_test.go`, `resolution_notification_test.go`, `retracted_cve_test.go`, `match_inputs_recheck_test.go`, `lookback_test.go`, `dryrun_tx_test.go` (`postfilter_test.go` goes with U-dsl-tables, AN-13) | Low; verify with `-count=3 -race` on the changed tests |
| AN-4 | performance | about 6 s | `TestEvaluateBatch_PaginatesMultiplePages` (`evaluator_test.go:2178`): 1,050 single-row raw inserts to exceed a 1,000-row page | Seed through `merge.Ingest` with the concurrent loop (`ingestScoredCVEs` pattern), or one set-based statement if AN-5 is not adopted | `evaluator_test.go` | Low |
| AN-5 | inconsistency (pitfall) | 62 raw-SQL CVE inserts, including the 2,005-row activation fixture (`activation_page_test.go:65-96`) and the 1,005-row keyset fixture (`evaluator_test.go:1576-1585`). Converting thousands of rows to merges may be slower than the raw inserts: measure, and consider test-only page-size setters for activation and batch pagination first (Astra) | `evaluator_test.go:87,214,340`; `activation_page_test.go:68`; `kev_fields_test.go:32-33` | Replace with merge-pipeline builders (the `watchlist_cve_test.go` helpers move to a shared file). Do together with AN-2 and AN-4 | same files | Medium: many tests; fixtures must keep the same statuses, scores and timestamps. Regression trap (Astra): a merge stamps both `date_modified_canonical` and `date_match_inputs_changed` (`internal/store/queries/cves.sql:4-18`) and batch selection reads both (`evaluator.go:1091-1103`), while the cursor tests adjust only the first (`evaluator_test.go:1499-1509,2095-2107`); after conversion they must set both, as `batch_candidates_test.go:35-58` does. Rows with a NULL status and rejected rows that still satisfy the numeric predicate must be kept (`evaluator_test.go:524-539,641-669`) |
| AN-6 | cannot-fail | 5 tests | `TestRuleCache_*` store nil rules | Store distinct non-nil `*dsl.CompiledRule` values and assert identity on `Get` | `evaluator_test.go` | Low |
| AN-7 | performance / clock | 10 ms per run; flake risk | `evaluator_test.go:1461` sleeps so `date_modified_canonical` (database clock) is after the cursor (Go clock) | Stamp the second CVE's change time explicitly, as `backdateModified` does (`evaluator_test.go:2291`) | `evaluator_test.go` | Low |
| AN-8 | inconsistency | 62 call sites | `createTestOrg` raw insert vs `testutil.MustCreateOrg` | Use `MustCreateOrg` | most test files | Low, mechanical; do with AN-5 to avoid touching files twice |
| AN-9 | duplicate (visibility) | 2 tests | loops without `t.Run` in `kev_fields_test.go:19,136` | Wrap rows in `t.Run` | `kev_fields_test.go` | Low |

### AN-1 detail: what each `SeedCorpus` caller needs

"Writes corpus" means it changes CVE data after the seed (alert rules, events and watchlists are org data and do not count).

| Test | s | Asserts | Writes corpus | This session | Astra | Proposal |
|---|---|---|---|---|---|---|
| `TestDryRunRule_OtherOrgWatchlistMatchesNothing` `dryrun_lookback_test.go:421` | 36.5 | Owner org's dry-run matches exactly the two listed CVEs; caller org matches none, compiled either way | No | targeted | targeted | `CVE-2017-5638`, `CVE-2021-44228` critical/high plus one unlisted critical CVE as the negative control |
| `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` `dryrun_unsaved_rule_test.go:28` | 30.5 | Unsaved dry-run count equals the saved rule's activation; no events or runs written | No | targeted | targeted | Two critical/high CVEs in the look-back window, one low |
| `TestProductMatch_SeededCorpus` `product_match_test.go:331` | 14.1 | fastify CNA-only match; nodejs:node.js matches exactly two CVEs; google:brotli exactly one | No | read-only corpus or targeted | targeted | The three named CVEs through `GoldenPatch` (NVD and MITRE records). Still serial while `GoldenPatch("nvd")` sets the environment |
| `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` `stored_conditions_test.go:21` | 14.1 | Control rule fires once per critical CVE; unknown-key rules set to error with no events | No | targeted | targeted | One critical and one non-critical CVE |
| `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` `watchlist_cve_test.go:220` | 13.9 | A KEV CVE listed after it entered KEV alerts once; a non-KEV CVE does not | Yes (`ageCorpus`) | targeted | targeted | `ingestPublished` + `ingestKEVListing`, as `TestWatchlistCVE_RemovedCVEStopsMatching` (same file, parallel) already does |
| `TestDryRunLookback_SeededCorpus` `dryrun_lookback_test.go:145` | 24.0 | Window counts, severity and KEV buckets, samples, 53 weeks, regex filtering | No | seeded template | seeded template | Needs matches before, in and after the window, Chrome and non-Chrome. Could be hand-crafted (about six CVEs), but the realistic aggregation is the point; keep the corpus |
| `TestKEVFields_SeededCorpus` `kev_fields_test.go:136` | 15.5 | Exact sets of ten named KEV records | No | seeded template | seeded template | Keep the corpus |
| `TestProductMatch_SameAnswerOnEveryPath` `product_match_test.go:383` | 26.1 | Search, activation and dry-run agree for eight rules | Yes (11 merges) | seeded template | corpus breadth | Clone per test; writes are fine on a clone |
| `TestProductMatch_CandidateFormEqualsRangeForm` `product_candidate_form_test.go:73` | 15.4 | Range form equals bound-array form for 13 rules | Yes (19 merges) | seeded template | corpus breadth | Same |

A seeded template cloned per test serves all four kept callers, including the two that write, because each clone is private. Astra's caveat: `GoldenPatch` runs the feed's whole golden fetch and the NVD one sets the environment, so hand-crafted patches are cheaper where golden provenance adds nothing.

## 8. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-alert-corpus | AN-1 (five targeted replacements), AN-9 | `dryrun_lookback_test.go` (one test), `dryrun_unsaved_rule_test.go`, `product_match_test.go` (one test), `stored_conditions_test.go`, `watchlist_cve_test.go`, `kev_fields_test.go` | No. The four kept callers move to the seeded template in a later unit once H1 is on `origin/dev` |
| U-alert-cap | AN-2, AN-4 | `evaluator.go`, `lookback.go`, `export_test.go`, `evaluator_test.go` (cap and pagination tests), `dryrun_lookback_test.go` (cap test) | No. Production change: needs a decision first |
| U-alert-seeding | AN-5, AN-6, AN-7, AN-8, AN-3 | `evaluator_test.go`, `activation_page_test.go`, `late_binding_test.go`, `reopen_event_test.go`, `org_suspension_test.go`, `resolution_notification_test.go`, `retracted_cve_test.go`, `match_inputs_recheck_test.go`, `lookback_test.go`, `dryrun_tx_test.go`, and the `createTestOrg` call sites of every other test file (AN-8) | No. Shares `evaluator_test.go` with U-alert-cap and, through AN-8, most files with U-alert-corpus, so the three alert units land one after another: corpus, cap, seeding |
| U-alert-template | AN-1 (four kept callers) | `dryrun_lookback_test.go`, `kev_fields_test.go`, `product_match_test.go`, `product_candidate_form_test.go` | Yes: H1, and H1a for the NVD golden callers to run in parallel. Shares files with U-alert-corpus and U-alert-seeding, so it lands after them |

Expected effect if all land: the package drops from about 349 s to roughly 40-60 s (one template seed of about 14 s, container start about 11 s, the rest parallel). This is an estimate from the baseline figures, not a measurement.
