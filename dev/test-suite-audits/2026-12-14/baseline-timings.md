# Test-suite audit, 2026-12-14: baseline timings

One timed run of every Go package with tests, and one timed run of the Vitest suite, taken before any fix. Every later measurement in the campaign is compared with these logs. The method and its limits are decision "What is measured, and what the measurements can show" in `DECISIONS.md`.

## Method

- Commit: `origin/dev` at `36c52358` (merge of PR #324).
- Go: one `go test` process per package, packages one after another, no `-race`, no `-p`:

  ```
  go test -json -count=1 -timeout=900s <package> > baseline/<slug>.jsonl 2>&1
  ```

  `<slug>` is the import path without the module prefix and with `/` replaced by `-` (`internal-api.jsonl`). The package list is the `ok` lines of `go test -list '.*' ./...` (40 packages).
- Vitest: `npx vitest run --reporter=default --reporter=json`, from `web/`, with the JSON report saved as `baseline/vitest.json`.
- Logs are outside the repository, in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline\`. Tables are derived from the logs by two tools that run no test:

  ```
  test-timing-report --kind go --out timing-report --top 25 baseline/*.jsonl     # per-package directories: summary.md, tests.tsv, gaps.tsv, timeline.tsv
  test-targeted timings --log baseline/<slug>.jsonl ... --top 30                 # the two tables below
  ```

- **Wall** is the time from the start of one package's `go test` command to the start of the next, so it includes compilation and linking. **Elapsed** is the package's own figure in its `-json` pass event. **Cases** counts every test and subtest that reported a result. **Serial tests** are top-level tests that never called `t.Parallel`. **Summed test time** adds each test's running time; a parallel test is not counted while paused. **Mean in flight** is summed test time divided by the window from the first test start to the last test end.

## Host conditions

- Windows 11 host, 24 logical CPUs, Docker Desktop shared with other sessions. Docker was not restarted during the run.
- Go baseline: 06:41:48 to 06:57:53 UTC, 965 s. All 40 packages passed (exit 0). No package needed a rerun.
- Other load in the same window: one Postgres test container and one Ryuk container of another CVErt-Ops session were up when the run started. This campaign's five child sessions started in the same minutes and read files. Four Codex turns started at about 06:42 UTC. A laserfiche-cli-mcp session ran a contract suite, a 30 s `go test` and a 6-minute pytest run in the same half hour. None of them used Docker.
- Timings on this host are noisy. Use these numbers to rank packages and tests, and compare before and after only within the same package under the same method.

## Go: per package

Sorted by wall-clock.

| Package | Wall s | Elapsed s | Top-level tests | Cases | Serial tests | Serial test time s | Summed test time s | Mean in flight |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `internal/alert` | 357 | 349.5 | 124 | 259 | 92 | 346.1 | 367.8 | 0.71 |
| `internal/api` | 141 | 138.7 | 1199 | 2047 | 91 | 101.2 | 986.1 | 6.05 |
| `internal/store` | 80 | 76.3 | 657 | 712 | 5 | 48.6 | 403.1 | 5.58 |
| `cmd/cvert-ops` | 54 | 31.3 | 50 | 85 | 5 | 20.4 | 93.2 | 3.67 |
| `internal/testutil` | 49 | 46.2 | 14 | 22 | 11 | 39.2 | 46.1 | 1.01 |
| `internal/merge` | 40 | 38.1 | 209 | 351 | 16 | 35.4 | 77.9 | 2.08 |
| `internal/notify` | 27 | 24.4 | 199 | 447 | 66 | 3.2 | 189.6 | 8.61 |
| `dev/cmd/capture-feeds` | 24 | 1.9 | 4 | 4 | 4 | 0.3 | 0.3 | 1.00 |
| `docker` | 21 | 16.5 | 13 | 26 | 0 | 0.0 | 78.6 | 4.89 |
| `internal/check` | 17 | 7.0 | 121 | 857 | 1 | 0.0 | 9.4 | 2.57 |
| `internal/worker` | 14 | 9.7 | 29 | 29 | 0 | 0.0 | 29.9 | 4.33 |
| `migrations` | 13 | 7.8 | 13 | 15 | 0 | 0.0 | 69.2 | 11.09 |
| `internal/feed/epss` | 13 | 10.6 | 30 | 52 | 19 | 9.3 | 10.0 | 1.00 |
| `internal/audit` | 12 | 7.8 | 29 | 29 | 0 | 0.0 | 45.9 | 7.98 |
| `internal/ingest` | 10 | 7.6 | 51 | 61 | 47 | 6.9 | 7.0 | 1.01 |
| `internal/secure` | 9 | 6.4 | 20 | 20 | 13 | 5.2 | 5.5 | 1.04 |
| `internal/retention` | 8 | 5.6 | 14 | 14 | 0 | 0.0 | 68.6 | 13.92 |
| `internal/doctor` | 8 | 6.5 | 35 | 39 | 0 | 0.0 | 44.5 | 8.74 |
| `internal/feed/redhat` | 7 | 5.2 | 22 | 42 | 2 | 5.0 | 5.1 | 1.01 |
| `internal/feed/generic` | 7 | 6.0 | 129 | 145 | 18 | 0.0 | 49.6 | 10.26 |
| `internal/ai` | 7 | 0.2 | 35 | 35 | 0 | 0.0 | 0.0 | 1.00 |
| `internal/feed/msrc` | 6 | 4.2 | 17 | 17 | 1 | 3.0 | 5.0 | 1.51 |
| `internal/version` | 4 | 0.9 | 33 | 568 | 1 | 0.0 | 0.4 | 5.06 |
| `internal/fixstatus` | 4 | 0.9 | 15 | 154 | 0 | 0.0 | 0.1 | 7.07 |
| `internal/auth` | 4 | 0.9 | 54 | 59 | 0 | 0.0 | 0.4 | 5.43 |
| `internal/feed/ghsa` | 3 | 1.2 | 21 | 65 | 4 | 0.0 | 1.0 | 2.04 |
| `internal/feed` | 3 | 0.2 | 66 | 85 | 0 | 0.0 | 0.3 | 4.10 |
| `internal/metrics` | 2 | 0.6 | 9 | 9 | 9 | 0.0 | 0.0 | 1.00 |
| `internal/log` | 2 | 0.5 | 16 | 16 | 0 | 0.0 | 0.0 | 6.43 |
| `internal/feed/osv` | 2 | 0.4 | 25 | 70 | 1 | 0.2 | 0.3 | 1.62 |
| `internal/feed/nvd` | 2 | 0.2 | 33 | 76 | 8 | 0.1 | 0.2 | 2.90 |
| `internal/feed/mitre` | 2 | 0.3 | 43 | 78 | 6 | 0.1 | 0.3 | 2.70 |
| `internal/feed/csaf` | 2 | 0.5 | 8 | 8 | 0 | 0.0 | 0.0 | 5.00 |
| `internal/ecosystem` | 2 | 0.3 | 22 | 22 | 0 | 0.0 | 0.0 | 1.33 |
| `internal/dbutil` | 2 | 0.4 | 3 | 8 | 0 | 0.0 | 0.0 | 1.00 |
| `internal/config` | 2 | 0.6 | 38 | 58 | 30 | 0.1 | 0.1 | 1.00 |
| `internal/alert/dsl` | 2 | 0.9 | 233 | 289 | 7 | 0.0 | 1.1 | 16.35 |
| `internal/tier` | 1 | 0.4 | 2 | 18 | 2 | 0.0 | 0.0 | 0.49 |
| `internal/feed/kev` | 1 | 0.2 | 27 | 74 | 5 | 0.0 | 0.0 | 2.02 |
| `internal/crypto` | 1 | 0.3 | 24 | 24 | 0 | 0.0 | 0.0 | 1.00 |
| **Total** | 965 | 817.2 | 3,686 | 6,989 | 464 | 624.3 | 2,596.6 | |

The 3,686 top-level tests are 3,685 tests and 1 fuzz target, which `go test` runs once over its seed corpus.

## What the table shows

1. **Serial tests are most of the suite's time.** 464 of 3,686 top-level tests never call `t.Parallel`. Their running time adds up to 624 s, against 817 s of package elapsed time for the whole suite. A serial test runs alone, before the package's parallel tests are released, so each second of it is a second of wall-clock.
2. **`internal/alert` is the largest single cost: 357 s of 965 s.** It ran 92 of its 124 top-level tests serially, with a mean of 0.71 tests in flight. For 117 s of its 348 s test window the timing report shows no test running (six gaps, listed in `timing-report/internal-alert/gaps.tsv`). That time is not idle: each gap is a serial parent test doing its own setup (`testutil.SeedCorpus` and other fixtures) before its first subtest starts, which the report does not count as a running test (`inventory-internal-alert.md`, "Idle gaps"). `internal/api` has ten times as many tests and took 141 s.
3. **`internal/api` and `internal/store` are already parallel** (mean 6.05 and 5.58 in flight). Their remaining serial time, 101 s and 49 s, is concentrated in a few tests, most of them named after the seeded corpus (next section).
4. **Compilation is a visible share of small packages.** Wall minus elapsed is 148 s over the run: `cmd/cvert-ops` 23 s, `dev/cmd/capture-feeds` 22 s for 0.3 s of tests, `internal/check` 10 s, `internal/ai` 7 s. This is build and link time on a host under load, and it is paid again whenever a package's dependencies change.
5. **`internal/testutil`'s own tests take 49 s**, almost all of it serial: `TestSeedCorpus` 19.4 s and `TestRyuk_ReapsOrphanedContainers` 17.9 s.

## Go: slowest top-level tests

A top-level test's time includes its subtests.

| # | Seconds | Parallel | Package | Test |
|---:|---:|---|---|---|
| 1 | 41.60 | no | `internal/alert` | `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap` |
| 2 | 36.52 | no | `internal/alert` | `TestDryRunRule_OtherOrgWatchlistMatchesNothing` |
| 3 | 33.92 | no | `internal/api` | `TestCVEs_KEVFieldsOnSeededCorpus` |
| 4 | 31.08 | no | `internal/alert` | `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` |
| 5 | 30.46 | no | `internal/alert` | `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` |
| 6 | 29.47 | no | `internal/alert` | `TestDryRunLookback_CandidateCap` |
| 7 | 26.54 | no | `internal/alert` | `TestProductMatch_SameAnswerOnEveryPath` |
| 8 | 24.15 | no | `internal/alert` | `TestDryRunLookback_SeededCorpus` |
| 9 | 19.82 | no | `cmd/cvert-ops` | `TestRunMigrate_RunsWithoutEncryptionKey` |
| 10 | 19.55 | no | `internal/merge` | `TestMaterialHash_GoldenCorpusMatchesPins` |
| 11 | 19.44 | yes | `internal/notify` | `TestWorker_EmailChannel_InvalidSMTP` |
| 12 | 19.43 | yes | `internal/notify` | `TestWorker_EmailDigestBranch` |
| 13 | 19.42 | no | `internal/testutil` | `TestSeedCorpus` |
| 14 | 18.87 | no | `internal/store` | `TestReadCheckCandidates_EnrichmentFromCorpus` |
| 15 | 17.85 | no | `internal/testutil` | `TestRyuk_ReapsOrphanedContainers` |
| 16 | 16.51 | no | `internal/alert` | `TestProductMatch_CandidateFormEqualsRangeForm` |
| 17 | 16.20 | yes | `docker` | `TestAppRoleScriptCreatesRestrictedRoleWithConfiguredPassword` |
| 18 | 15.88 | no | `internal/api` | `TestGetCVEFixStatus_SeededCorpus` |
| 19 | 15.87 | no | `internal/store` | `TestExecuteDSLQuery_EmptySeverityLists` |
| 20 | 15.63 | yes | `docker` | `TestAppRoleScriptFailsInitializationWithoutPassword` |
| 21 | 15.62 | no | `internal/api` | `TestCheckIntegration_GoldenCorpusNoCursors` |
| 22 | 15.52 | no | `internal/alert` | `TestKEVFields_SeededCorpus` |
| 23 | 15.38 | yes | `internal/notify` | `TestWorker_ResolutionEmailReachesSMTP` |
| 24 | 14.10 | no | `internal/alert` | `TestProductMatch_SeededCorpus` |
| 25 | 14.07 | no | `internal/alert` | `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` |
| 26 | 13.92 | no | `internal/alert` | `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` |
| 27 | 13.78 | no | `internal/store` | `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` |
| 28 | 13.75 | no | `internal/api` | `TestCheckIntegration_GoldenCorpus` |
| 29 | 13.55 | yes | `internal/store` | `TestRecordActivationAlertEvents_FullPage` |
| 30 | 13.15 | no | `internal/merge` | `TestSeedCorpus_StoresOnlyCanonicalEcosystems` |

24 of the 30 are serial. Thirteen top-level tests have `Corpus` in their name; together they took 218 s (`internal/api` 4 tests, 79.2 s; `internal/alert` 3, 53.8 s; `internal/merge` 3, 33.2 s; `internal/store` 2, 32.6 s; `internal/testutil` 1, 19.4 s). `testutil.SeedCorpus` has 20 call sites, so this is a lower bound on its cost: a caller that does not name the corpus is not counted. The first serial test of a package also pays for the package's Postgres container start and template migration, which this table cannot separate from the test's own work. The split was measured afterwards with five instrumented targeted runs: container start is 4.1 to 9.3 s per test binary, template migration 1.1 to 2.2 s, and a clone of a corpus-seeded template costs about 0.02 s more than a clone of the empty one (`inventory-db-lifecycle.md`, the section with the measurement results).

## Vitest

`npx vitest run --reporter=default --reporter=json`, from `web/`, same commit: 50 files, 696 tests, all passed, 17.95 s wall-clock. Vitest's own split, summed over workers: environment 176.95 s, import 158.61 s, transform 37.55 s, tests 22.13 s. Slowest files by test execution: `views/__tests__/MembersView.test.ts` 2.5 s, `components/watchlist/__tests__/AddItemDialog.test.ts` 2.1 s, `views/__tests__/CveDetailView.test.ts` 2.0 s. Per-file detail is in `inventory-web-vitest.md`.

## CI, for comparison

CI runs the same tests with `-race` on Linux runners, split into jobs (`.github/workflows/ci.yml`). Two recent successful runs (2026-11-18 and 2026-12-09): the two `internal/api` shards about 4 to 4.5 minutes each, the two `internal/store` shards 1.5 to 3 minutes, `Test: Other` 5 to 6 minutes, Web under 2 minutes. `Test: Other` is the slowest job and it contains `internal/alert`, which this baseline shows as the largest package.
