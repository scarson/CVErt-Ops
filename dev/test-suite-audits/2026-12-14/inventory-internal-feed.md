# Inventory: `internal/feed` and its adapter packages

Area `store-data`. Audited commit `origin/dev` at `36c52358`. Packages: `internal/feed`, `internal/feed/csaf`, `epss`, `generic`, `ghsa`, `kev`, `mitre`, `msrc`, `nvd`, `osv`, `redhat`. Commands run from the repository root. Finding IDs use the area prefix `SD`, numbered across the area's inventory files. Section 9 lists every helper request of the area for the `infra` session.

Golden-file tests (`internal/feed/<adapter>/golden_test.go`) are in scope for speed and consistency (`CAMPAIGN.md` section 2). No finding here deletes or skips one, edits its captured `testdata`, or changes what it asserts. Two findings (SD-50, SD-51) change how a golden test builds its adapter and share one fetch between two golden tests; section 7 says what that removes.

## 1. Shape

Per package. Top-level tests from `baseline/go-test-list.txt` (lines before the package's `ok` line). Cases: all test cases in the baseline log, subtests included, with the leaf count in brackets where it differs. Elapsed: the package's `pass` event. Both through `test-timing-report` (reports under `runs/store-data/baseline-report/<package-slug>/`). `httptest` servers: `grep -hcE 'httptest\.New(TLS|Unstarted)?Server' internal/feed/<p>/*_test.go`. Serial: top-level tests with no `t.Parallel` (the `awk` per-function command in `inventory-internal-store.md` section 1.1, run per package).

| Package | Test files | Top-level tests | Cases | Elapsed (s) | `httptest` servers | `NewTestDB` | Serial top-level tests | Assertions |
|---|---|---|---|---|---|---|---|---|
| `internal/feed` | 6 | 66 | 85 (80 leaf) | 0.23 | 10 | 0 | 0 | stdlib, `client_test.go` testify |
| `csaf` | 1 | 8 | 8 | 0.46 | 0 | 0 | 0 | stdlib |
| `epss` | 6 | 30 | 52 (49 passed, 3 skipped) | 10.62 | 14 | 8 | 19 | stdlib |
| `generic` | 10 | 129 | 145 (142 leaf) | 5.99 | 34 | 4 | 16 | testify in 8 files; 3 files mix (section 3) |
| `ghsa` | 4 | 21 | 65 (61 leaf) | 1.18 | 11 | 0 | 4 | stdlib |
| `kev` | 2 | 27 | 74 (67 leaf) | 0.16 | 6 | 0 | 5 | stdlib |
| `mitre` | 4 | 43 | 78 (71 leaf) | 0.29 | 7 | 0 | the golden tests (no `t.Parallel` in `golden_test.go`) | stdlib |
| `msrc` | 2 | 17 | 17 | 4.17 | 6 | 0 | 1 (`TestFetch_GoldenFiles`) | stdlib |
| `nvd` | 2 | 33 | 76 (69 leaf) | 0.23 | 10 | 0 | 8 (every golden test; `fetchGolden` calls `t.Setenv`) | stdlib |
| `osv` | 4 | 25 | 70 (64 leaf) | 0.41 | 7 | 0 | 1 | stdlib |
| `redhat` | 2 | 22 | 42 (40 leaf) | 5.21 | 9 | 0 | 2 (both golden tests) | stdlib |

114 `httptest` servers in all (`grep -rhcE 'httptest\.New(TLS|Unstarted)?Server' --include=*_test.go internal/feed | awk '{s+=$1}END{print s}'`).

Sleeps: `internal/feed/breaker_test.go:52` (100 ms, waits out a 50 ms breaker timeout), `epss/adapter_test.go:508` (600 ms: twice a 300 ms client timeout, by design), `epss/apply_batch_integration_test.go:432` (20 ms poll), `mitre/walk_test.go:494` (10 ms poll), `generic/adapter_test.go:932` (a delay the test injects). `t.Setenv`: `generic/adapter_test.go` three auth tests (credentials are read from the environment by design), `ghsa/adapter_test.go:1260` (`TestNewReadsGHSATokenOnly`), `nvd/golden_test.go:214` and `epss/golden_test.go:199` (both set `NVD_API_KEY` for the one-page NVD fixture; the key changes no timing there, only the `apiKey` request header, `nvd/adapter.go:192-195`).

## 2. Time

Wall-clock in the orchestrator's table (`per-package.tsv`, build included; serial baseline of the whole suite 965 s): epss 13 s, generic 7 s, redhat 7 s, msrc 6 s, ghsa 3 s, internal/feed 3 s, the rest 1 to 2 s. epss runs serially (1.00 in flight): 19 of its 30 top-level tests have no `t.Parallel`, most because they capture the default logger. redhat, msrc and ghsa time is real rate-limiter waits (below).

Packages ranked by elapsed, with where the time goes (from each package's `tests.tsv`):

| Package | Elapsed | Where it goes |
|---|---|---|
| `epss` | 10.62 s | Serial run. `TestApply_ConstraintViolation_FailsRun` 4.23 s (the binary's first `NewTestDB`: container start and template migration), `TestApply_ConcurrentFirstIngestKeepsScore` 3.05 s (200 merges racing one apply), `TestApply_GoldenFiles` 1.39 s, `TestApply_SlowApplyDoesNotHitClientTimeout` 0.62 s (the 600 ms sleep), the other DB tests 0.12 to 0.15 s each. The parallel phase is 0.62 s. |
| `generic` | 5.99 s | Parallel. The `TestMerge_*` tests (`merge_test.go`, 4 `NewTestDB`) take about 5.1 s each because they wait for the container. `TestAdapter_URLUnreachable` 1.0 s (connects to `192.0.2.1:1` and waits out its 1 s timeout, `adapter_test.go:937-951`) and `TestAdapter_RateLimiting` 0.51 s run inside that window. |
| `redhat` | 5.21 s | `TestFetch_GoldenFiles` 2.51 s and `TestFetch_GoldenFiles_RedHatReleaseDate` 2.50 s, serial: each calls `fetchGolden`, which builds `redhat.New` and fetches five detail pages through the real 500 ms limiter (`adapter.go:69,453`). Everything else is under 0.03 s. |
| `msrc` | 4.17 s | `TestFetch_GoldenFiles` 3.00 s, serial: three CSAF documents through the real 1 s limiter (`adapter.go:67,378`). Then `TestFetch_Success` 1.00 s and `TestFetch_CSAFHTTPError` 1.00 s in parallel: both build `New(client)` with the real limiter (`adapter_test.go:469`, `:698-...`), although the package already sets `rate.Inf` in its fixture at `adapter_test.go:577`. |
| `ghsa` | 1.18 s | `TestFetch_OnePagePerCall` 1.00 s: two pages through the real 1 s limiter (`adapter_test.go:1103`). |
| the rest | under 0.5 s each | |

Limiter and timer waits that set package wall-clock: Red Hat 5.0 s, MSRC 4.0 s, GHSA 1.0 s. EPSS's 0.6 s sleep and generic's 1.5 s fall inside the container wait. About 5.5 s more is inside every `SeedCorpus` call (MSRC and Red Hat, through `internal/testutil/seedcorpus.go`), which `inventory-internal-store.md` and `inventory-internal-merge.md` count.

## 3. Fakes and helpers

### Transports that redirect an adapter's fixed URL

| Copy | Package | Test package | Could use `testutil.NewURLRewriteTransport`? |
|---|---|---|---|
| `redirectTransport` | `epss/adapter_test.go:552`, `ghsa/adapter_test.go:946`, `kev/adapter_test.go:1102`, `mitre/adapter_test.go:1090`, `msrc/adapter_test.go:26`, `nvd/adapter_test.go:1248`, `osv/adapter_test.go:776`, `redhat/adapter_test.go:669` | in-package (`package <adapter>`) | No: `internal/testutil/seedcorpus.go:20-27` imports all eight adapter packages, so an in-package test of any of them that imports `testutil` is an import cycle (implementation-log 2026-04-05T2031Z). The cycle is real for all eight. |
| `redirectTransport` | `internal/ingest/handler_archive_test.go:26` | `package ingest`, which already imports `testutil` | No cycle, but its semantics differ: it sends every request to the server, while `URLRewriteTransport` rewrites one prefix and lets other requests through (`internal/testutil/goldenserver.go:46-60`). Covered with H-5 (`inventory-internal-ingest.md`, SD-43). |
| `testutil.NewURLRewriteTransport` | used by the external-package golden tests (`<adapter>_test`) of all eight adapters, `migrations`, `internal/alert`, `internal/api` | | |

The eight copies differ in field names and in whether they keep an inner transport (`ghsa` and `msrc` do, `epss` takes `target string`). Command: `grep -rnE '^type redirectTransport' --include=*_test.go internal`. A leaf package with no project imports, holding both kinds of transport (rewrite one prefix; redirect everything) with an optional inner transport, is importable from the in-package tests without a cycle (helper request H-5).

### Golden fetch helpers

| Helper | Where | Duplicates |
|---|---|---|
| `fetchGolden` | `nvd/golden_test.go:161`, `mitre/golden_test.go:156`, `redhat/golden_test.go:22` | each repeats the fixture server of the matching `fetch<Feed>Golden` in `internal/testutil/seedcorpus.go` (`fetchNVDGolden` `:153-200`, `fetchMITREGolden`, `fetchRedHatGolden`); `msrc/golden_test.go:20-...` inlines the same server as `fetchMSRCGolden`. About 40 lines each. The adapter copies do more than return patches: the NVD copy returns the request count (logged, not asserted, `nvd/golden_test.go:142-156`), and the MITRE copy returns the `FetchResult`, whose one-page and incremental-cursor behaviour its tests assert (`mitre/golden_test.go:107-112,130-151`). |
| `newTestAdapter` | `mitre/adapter_test.go:1159`, `osv/adapter_test.go:835`, `redhat/adapter_test.go:1242` | package-local by necessity (they set unexported limiter fields); different signatures. Not a finding. |
| `newArchiveServer` | `internal/feed/archive_test.go:59`, `mitre/walk_test.go:82` | two small archive servers; a shared one would need a non-test package. Not worth a unit. |
| `NewGoldenServer` | `internal/testutil/goldenserver.go:16` | no caller outside its own test (`grep -rn 'NewGoldenServer(' --include=*_test.go . \| grep -v internal/testutil`). Every golden test needs routing or sequencing a file server cannot do. For the `infra` session: keep or remove. |

### Log capture

`epss/adapter_test.go:205-213` `captureWarnings` (exported to `epss_test` by `export_test.go`) replaces the default logger like `testutil.CaptureDefaultLog`; the in-package copy is forced by the same cycle. Its callers, and every caller of `applyFile` (`apply_batch_integration_test.go:27-35`, which fails on any warning), are serial for that reason.

### Mixed assertion styles in one file

- `generic/config_test.go:307,316,321,359`: four `t.Fatal(err)` setup checks in a file that checks every other setup error with `require.NoError`.
- `generic/adapter_test.go:504,613,660,1109,1184`: five `t.Fatalf` calls inside `httptest` handler functions. The testing package requires `FailNow` on the goroutine running the test; from a handler goroutine it ends only that goroutine. The test still fails (the failure is recorded), but the client then sees a dropped connection, so the reported failure can point at the wrong place. `t.Errorf` and `http.Error` fit there.
- `generic/csaf_walk_test.go:142`: one `t.Fatal` among `require` calls.

## 4. Tests that cannot fail

- `epss/apply_integration_test.go:26-36`: `TestApply_TODO`, `TestApply_ShortCircuitSameDay_TODO`, `TestApply_InvalidGzip_TODO` call `t.Skip` unconditionally, so they never test anything. The file's comment says item 1 is covered by `apply_batch_integration_test.go`, and names a helper that does not exist (`testutil.SetupTestDB()`). Same-day skipping and malformed scores are covered (`TestApply_SameDayCursorSkips`, `epss/adapter_test.go:156-183`; `:387-436`). No test was found for the invalid-gzip branch or the model-version-change warning (`epss/adapter.go:195-220`). For Sam: real tests for those two branches are preferable to deleting the stubs.
- `generic/merge_test.go:152` `TestLive_PresetsAgainstVendors` is skipped unless `CVERTOPS_LIVE_PRESETS=1`: an opt-in live test, correctly excluded from the default run. Not a finding.
- No test asserts only its own fake: the adapter tests assert the patches the adapter built from the server's bytes.

## 5. Duplicates

None found that are provably identical. The NVD golden tests (`nvd/golden_test.go:28-142`, 8 tests) each fetch the one-page fixture again; they assert different records, so they are not duplicates, and the repeat fetch costs under 0.03 s.

## 6. Placement

- `epss/adapter_test.go:860-877` `TestNullByteStripping` calls the shared `feed` utility directly, although its description says the adapter; `internal/feed/util_test.go:124-143` covers the same utility. Minor.
- Coverage of the adapters through the merge pipeline lives in `internal/merge` and `internal/testutil`; that is where it belongs.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| SD-50 | performance | 5.0 s of the 5.2 s `redhat` package | section 2 | Two changes in test files only: an `export_test.go` in `package redhat` that gives the external golden tests an adapter with an unlimited limiter (the in-package tests already do this, `adapter_test.go:1242-1246`), and one fetch shared by the two golden tests. Their assertions do not change. | `redhat/export_test.go` (new), `redhat/golden_test.go` | Low for what the golden tests assert (parsing and mapping of captured pages). It removes incidental coverage: today the golden tests also run the production limiter configuration. A unit test of the configured interval would keep that if wanted. |
| SD-51 | performance | about 4.0 s of the 4.2 s `msrc` package | section 2 | The same `export_test.go` change for `msrc_test`'s golden test; an unlimited limiter for `TestFetch_Success` and `TestFetch_CSAFHTTPError` | `msrc/export_test.go` (new), `msrc/golden_test.go`, `msrc/adapter_test.go` | As SD-50 |
| SD-52 | performance | 1.0 s of the 1.2 s `ghsa` package | `ghsa/adapter_test.go:1103` | Unlimited limiter in `TestFetch_OnePagePerCall` | `ghsa/adapter_test.go` | Low: the test checks one page per call, not the interval |
| SD-53 | performance | about 2 s of the 10.6 s `epss` package (inference: the 3.05, 1.39 and 0.14 s tests would move into the 0.62 s parallel phase; a parallel test cannot overlap the serial phase) | section 2; 19 serial tests. Most capture the log, directly or through `applyFile`, and must stay serial. Two DB tests capture nothing: `TestApply_ConcurrentFirstIngestKeepsScore` (3.05 s) and `TestApply_WaitsForMergeAdvisoryLock` (0.14 s). `TestApply_GoldenFiles` (1.39 s) is serial only because `seedNVDForEPSS` (`golden_test.go:156-...`) sets `NVD_API_KEY` for the one-page fixture. | First scope the lock wait in `TestApply_WaitsForMergeAdvisoryLock` (`apply_batch_integration_test.go:413-423` counts every ungranted advisory lock in the cluster, so a parallel `ConcurrentFirstIngest` could satisfy it) to this database and the merge key, as `internal/merge/reindex_integration_test.go:236-247` does. Then make the two parallel; drop the key from `seedNVDForEPSS` and make `TestApply_GoldenFiles` parallel. | `epss/apply_batch_integration_test.go`, `epss/golden_test.go` | Medium until the lock query is scoped; low after. The capturing tests stay serial and finish before any parallel test resumes. |
| SD-54 | inconsistency | 8 `testing.Short()` skips in `epss` DB tests; elsewhere only `internal/alert` (4) and `internal/testutil` (1) skip DB tests on `-short` | `grep -rn 'testing.Short()' --include=*_test.go internal` | Leave unless the orchestrator wants one rule; report only | none | n/a |
| SD-55 | cannot-fail | 3 tests that always skip | section 4 | For Sam: real tests for the invalid-gzip and model-version-change branches, then remove the stubs; or delete the stubs | `epss/apply_integration_test.go` | n/a, Sam decides |
| SD-56 | helper | 8 `redirectTransport` copies, about 10 lines each | section 3 | Leaf transport package (H-5), adopted by each adapter's in-package tests | the eight `adapter_test.go` files | Low |
| SD-57 | duplicate | 4 golden fixture servers repeated between the adapters' golden tests and `testutil/seedcorpus.go`, about 40 lines each | section 3 | Share the fixture serving only (H-7): each golden test keeps building its adapter, calling `Fetch` and asserting what it asserts today, including MITRE's page and cursor checks. A patches-only helper is not proposed: it would drop those checks. | `nvd`, `mitre`, `redhat`, `msrc` `golden_test.go` | Medium: the golden tests and `SeedCorpus` then share one server implementation; a mistake in it would hide from both. Break test required. |
| SD-58 | inconsistency | 10 assertion calls in three `generic` files, 5 of them `t.Fatalf` off the test goroutine | section 3 | `t.Errorf` + `http.Error` in handlers; `require.NoError` for the setup checks | `generic/adapter_test.go`, `generic/config_test.go`, `generic/csaf_walk_test.go` | Low |
| SD-59 | performance | about 1 s, inside the 5 s container wait: no package saving | `generic/adapter_test.go:937-951` | Not proposed. A refused local port would give the same error without the wait, if the container start ever gets shorter. | none | n/a |
| SD-60 | consistency | no measurable saving: 8 serial NVD golden tests, 12 serial parser tests in `generic/index_test.go`, 4 serial `capture-feeds` tests (SD-20) | sections 1, 2 | Incidental clean-up only: `t.Parallel()` where nothing forces serial, done with other changes to the same files; NVD golden tests after H-1 removes the need for the key | as touched | Low |

## 8. Proposed fix units

Waves as in `inventory-internal-store.md` section 8: no two units of one wave share a file; a later-wave unit touches an earlier unit's file only after that unit has merged.

| Unit | Wave | Findings | Files | Depends on |
|---|---|---|---|---|
| U-feed-1 "feed tests skip real rate limits; epss DB tests run in parallel" | 1 | SD-50, SD-51, SD-52, SD-53 | `redhat/export_test.go` (new), `redhat/golden_test.go`, `msrc/export_test.go` (new), `msrc/golden_test.go`, `msrc/adapter_test.go`, `ghsa/adapter_test.go`, `epss/apply_batch_integration_test.go`, `epss/golden_test.go` | nothing. Expected saving: about 12 s of package wall-clock across `redhat` (5.0), `msrc` (4.0), `ghsa` (1.0), `epss` (about 2). The golden-test changes need Sam's agreement (section 7, SD-50). |
| U-feed-2 "generic assertion consistency" | 1 | SD-58, the `generic/index_test.go` part of SD-60 | `generic/adapter_test.go`, `generic/config_test.go`, `generic/csaf_walk_test.go`, `generic/index_test.go` | nothing |
| U-feed-3 "one redirect transport for adapter and ingest tests" | 2 | SD-56, SD-43 | the eight `adapter_test.go` files, `internal/ingest/handler_archive_test.go` | H-5; after U-feed-1 (`ghsa`, `msrc` adapter tests) and U-ingest-1 (`handler_archive_test.go`) |
| U-feed-4 "golden tests share the fixture servers" | 2 | SD-57, the NVD part of SD-60 | `nvd`, `mitre`, `redhat`, `msrc` `golden_test.go` | H-7 (and H-1 for the NVD key); after U-feed-1 |

## 9. Helper requests for the `infra` session (whole area)

| ID | Helper | What it does | Call sites it replaces | Expected saving |
|---|---|---|---|---|
| H-1 | Corpus seeded once per test binary | First use seeds a second template database (`SeedCorpus` as today), later uses clone it (`NewCorpusTestDB(t)` or similar). Requirements from the review with Astra: the template belongs to the binary, not to the first test (ordinary `NewTestDB` ties its database and pools to the calling test's cleanup, `internal/testutil/postgres.go:135-176`), and its pools are closed before any clone (`CREATE DATABASE ... TEMPLATE` refuses a template with connections); merges stay in today's order with EPSS last (`seedcorpus.go:52-95`); if the feeds are fetched concurrently to overlap the MSRC and Red Hat waits, the fetches must report errors back to the test goroutine instead of calling the existing fatal helpers from workers (`seedcorpus.go:425-439`); no `t.Setenv` for NVD (the one-page fixture makes the key irrelevant). Golden patches cached per binary for `GoldenPatch`/`GoldenAdvisory` must give each caller its own copy of mutable data: a JSON round trip loses `RawPayload` (`internal/feed/interface.go:70-98`). | `SeedCorpus`: 19 callers (store 3, merge 2, alert 9, api 4, testutil 1; a twentieth grep match is the definition). Callers that should keep a fresh seed: `TestSeedCorpus` in `internal/testutil` (it tests the seeding), and the `internal/api` fix-status test that requires first-seen times within the last hour (`internal/api/cves_fix_status_test.go:52-54,96-100`). The two `internal/api` check tests must clone before building their security fixture (`check_integration_test.go:40-57`). `GoldenPatch`/`GoldenAdvisory`: 22 (merge 12, api 6, alert 3, migrations 1). | store about 45 s of 76 s, merge about 18 s of 38 s; `internal/alert`'s nine callers sum to about 192 s of test time (Astra's sum from `baseline/internal-alert.jsonl`) |
| H-2 | `TestDB.MustCreateOrgMember` | create a membership or fail the test | 36 discarded and 63 checked in `internal/store`, 6 and 62 in `internal/api`, 1 in `cmd/cvert-ops` | none; correctness of setup |
| H-3 | `TestDB.MustCreateAlertRule`, `MustSetOrgSuspended`, `CountPendingDeliveries` | the helpers copied between `internal/store` and `internal/notify` (`mustCreateNotificationChannel` stays separate: the two copies have different contracts) | 2 copies each (`inventory-internal-store.md` section 3) | none |
| H-4 | Bulk existence-only CVE seeding | many CVEs with no other fields, for tests that need only that each CVE exists. It must not change `merge.Ingest`, which owns its transaction (`internal/merge/pipeline.go:77-82`); production code is out of scope. | `TestRecordActivationAlertEvents_FullPage` (1,000 merges, 13.6 s). Not the digest test, which needs status, severity and exact timestamps. | up to about 12 s of the store parallel phase's long pole, overlapping with the `CPERowsBelow` tests; measure first |
| H-5 | Leaf package of test transports with no project imports | a prefix-rewrite transport and a redirect-everything transport, each with an optional inner transport, importable from in-package adapter tests | 8 `redirectTransport` copies in adapter tests, 1 in `internal/ingest` | none |
| H-6 | `TestDB.MustIngest(t, patch, source)` | `merge.Ingest` or fail the test | 2 copies in `internal/merge`, 2 in `internal/store`; 158 inline `merge.Ingest` calls in tests repo-wide, of which the eligible ones (not needing the returned error, not in goroutines) are fewer and not yet counted | none; last wave |
| H-7 | Shared golden fixture servers | the fixture servers of `seedcorpus.go`, exported for the adapters' golden tests, which keep their own adapter construction, `Fetch` calls and assertions | 4 duplicated servers (section 3) | none |
