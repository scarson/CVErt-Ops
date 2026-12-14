# Inventory: `SeedCorpus`, `GoldenPatch` and `GoldenAdvisory`

Area `infra`, test-suite audit of 2026-12-14. Audited commit: `origin/dev` at `36c52358`. Code: `internal/testutil/seedcorpus.go`. Baseline figures come from the orchestrator's per-package `go test -json` logs (one package at a time, no `-race`), read with `test-timing-report --kind go` (columns of `tests.tsv`: duration, start, end, paused seconds).

## 1. What the helpers do

`SeedCorpus(t, db)` (`seedcorpus.go:41`) runs seven feed adapters, in merge-precedence order (NVD, MITRE, GHSA, OSV, KEV, MSRC, Red Hat; `seedcorpus.go:59-67`), each against an `httptest` server that serves its golden fixtures, and passes every patch to `merge.Ingest` one at a time. Then it applies EPSS scores (`applyEPSSGolden`, `seedcorpus.go:387`) through the EPSS adapter's `Apply`, which needs the CVE rows to exist. It returns `SeedStats` (CVE count, feeds seeded, feed names). Only `TestSeedCorpus` reads the stats (`grep -rn 'SeedCorpus(t' --include='*_test.go' . \| grep ':='`).

`GoldenPatch(t, feed, cveID)` and `GoldenAdvisory(t, feed, sourceID)` (`seedcorpus.go:114,121`) run one adapter (NVD, MITRE, KEV or OSV) over its fixtures and return one patch. Each call runs the whole adapter fetch again.

## 2. What one call costs, and why

### Rate-limiter waits

Every adapter is built with `rate.NewLimiter(rate.Every(d), 1)`. The bucket starts full, so the first `Wait` returns at once and each later request waits `d`. Requests per `SeedCorpus` call against the golden fixtures, read from the adapters and the fixture directories:

| Feed | Limiter | Requests | Waits | Wait time | Evidence |
|---|---|---|---|---|---|
| NVD | 0.6 s with `NVD_API_KEY`, 6 s without (`internal/feed/nvd/adapter.go:83-90`) | 1: one fixture page (`ls internal/feed/nvd/testdata/golden`) with 29 results, under the 2,000 page size, and a response timestamp equal to the cursor's `WindowEnd` (`internal/feed/nvd/testdata/golden/page-001.json:2-7`; the adapter prefers the body's timestamp to the `Date` header, `adapter.go:169-179`), so `computeNextCursor` returns "caught up" (`adapter.go:261-288`) | 0 | 0 s | |
| MITRE | 5 s (`internal/feed/mitre/adapter.go:88`) | 1 archive download | 0 | 0 s | |
| GHSA | 1 s (`internal/feed/ghsa/adapter.go:89`) | 1 page | 0 | 0 s | |
| OSV | 1 s list limiter, 5 s archive limiter (`internal/feed/osv/adapter.go:86,94`) | 1 `modified_id.csv`, 1 `all.zip` | 0 | 0 s | separate limiters, each used once |
| KEV | 5 s (`internal/feed/kev/adapter.go:68`) | 1 catalog | 0 | 0 s | |
| MSRC | 1 s (`internal/feed/msrc/adapter.go:67`), waits before `changes.csv` (`:314`) and each CSAF file (`:378`) | 1 + 3 CSAF files (`ls internal/feed/msrc/testdata/golden/csaf`) | 3 | 3.0 s | |
| Red Hat | 0.5 s (`internal/feed/redhat/adapter.go:69`), waits before the list (`:399`) and each detail (`:453`) | 1 + 5 details (`ls internal/feed/redhat/testdata/golden/detail`) | 5 | 2.5 s | |
| EPSS | `minDownloadInterval` (`internal/feed/epss/adapter.go:128`) | 1 download | 0 | 0 s | |

Predicted limiter wait: about 5.5 s per call, nominal; the actual sleep can be a little shorter, because tokens refill while a response is processed. The adapters take no limiter from outside (`New(client *http.Client)` in each), so removing the waits needs a production change: an adapter option or an exported setter. That is out of scope for a test PR (`CAMPAIGN.md` section 2).

### Measured cost

| Package | Test | Kind | Seconds | Serial? |
|---|---|---|---|---|
| alert | `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | parent | 36.50 | yes |
| alert | `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` | leaf | 30.46 | yes |
| alert | `TestProductMatch_SameAnswerOnEveryPath` | parent | 26.13 | yes |
| alert | `TestDryRunLookback_SeededCorpus` | parent | 24.03 | yes |
| alert | `TestKEVFields_SeededCorpus` | leaf | 15.52 | yes |
| alert | `TestProductMatch_CandidateFormEqualsRangeForm` | parent | 15.36 | yes |
| alert | `TestProductMatch_SeededCorpus` | leaf | 14.10 | yes |
| alert | `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | parent | 14.07 | yes |
| alert | `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` | leaf | 13.92 | yes |
| api | `TestCVEs_KEVFieldsOnSeededCorpus` | parent | 33.85 | yes |
| api | `TestGetCVEFixStatus_SeededCorpus` | parent | 15.84 | yes |
| api | `TestCheckIntegration_GoldenCorpusNoCursors` | parent | 15.55 | yes |
| api | `TestCheckIntegration_GoldenCorpus` | parent | 13.43 | yes |
| merge | `TestMaterialHash_GoldenCorpusMatchesPins` | leaf | 19.55 | yes |
| merge | `TestSeedCorpus_StoresOnlyCanonicalEcosystems` | leaf | 13.15 | yes |
| store | `TestReadCheckCandidates_EnrichmentFromCorpus` (first DB test of the binary, so container start is included) | leaf | 18.87 | yes |
| store | `TestExecuteDSLQuery_EmptySeverityLists` | leaf | 15.87 | yes |
| store | `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` | leaf | 13.78 | yes |
| testutil | `TestSeedCorpus` (first DB test of the binary, so container start is included) | leaf | 19.42 | yes |

For a parent test the figure is its exclusive time (the seed runs in the parent before its subtests). Tests mapped to call sites with `grep -rn 'SeedCorpus(t' --include='*_test.go' .` and the enclosing `func`. These are whole-test durations: they include the test's own setup, extra ingestion, assertions and cleanup, and for the first DB test of a binary the container start. The 19 sum to 369.4 s; that is the observed serial budget of the callers, not the cost of seeding alone.

**Per feed.** `SeedCorpus` logs one line per feed when its patches are ingested ("SeedCorpus: nvd ingested 29 patches" and so on), and the `-json` log timestamps each line, so the gaps between lines split a seed by feed (fetch plus ingest; `grep -E 'SeedCorpus: [a-z]+ (ingested|applied)' baseline/<pkg>.jsonl` with the `Time` field). Three seeds, in seconds:

| Feed (patches) | store, `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` | testutil, `TestSeedCorpus` | alert, `TestDryRunRule_OtherOrgWatchlistMatchesNothing` |
|---|---|---|---|
| NVD (29) | about 1.3 (from the previous test's end) | — | about 4.8, clone included |
| MITRE (39) | 1.32 | 1.42 | 4.76 |
| GHSA (12) | 0.80 | 0.88 | 3.04 |
| OSV (68) | 3.63 | 3.50 | 10.73 |
| KEV (10) | 0.82 | 0.83 | 6.78 |
| MSRC (3) | 3.13 | 3.11 | 3.45 |
| Red Hat (5) | 2.69 | 2.66 | 2.74 |
| EPSS (21 scores) | 0.01 | 0.01 | 0.03 |
| Total | about 13.7 | about 12.4 after NVD | about 36.3 |

In a quiet package a seed is about 13.7 s: MSRC (3.1 s) and Red Hat (2.7 s) are almost all limiter wait, so the waits are about 40% of the seed, and fetching and merging the other five feeds is the rest. In `internal/alert` the same seed takes up to 36 s, with the merge-heavy feeds two to eight times slower and the rate-limited feeds unchanged, which points at the database being slower there (for example, goroutines from earlier alert tests still writing), not at the seed. Not established; the instrumented run 5 in `inventory-db-lifecycle.md` section 4 is meant to show it. `dev/testing-pitfalls.md` section 9 says "`SeedCorpus` takes ~10s (Docker startup)"; both the figure and the reason are out of date, and the entry should be corrected when the fix lands.

### Why every caller is serial

`fetchNVDGolden` calls `t.Setenv("NVD_API_KEY", "golden-test-dummy-key")` (`seedcorpus.go:184`). `t.Setenv` panics in a test that called `t.Parallel`, so every `SeedCorpus` caller and every `GoldenPatch` caller that asks for NVD is serial: 9 static call sites name `"nvd"` (`grep -rnoE 'Golden(Patch|Advisory)\(t, "[a-z]+"' --include='*_test.go' . \| sort \| uniq -c` gives nvd 9, mitre 5, kev 4, osv 2), and 2 more pass the feed in a variable that includes NVD (`internal/merge/version_ranges_integration_test.go:152-160,331-339`), 11 in all. Some of the 22 static sites are in loops, so a run makes more than 22 fetches. Go runs a serial top-level test while every parallel test of the binary is paused, so each serial seed adds its full time to the package's wall-clock. In the baseline, `internal/alert` had one test or fewer in flight for 347 of its 348 s window (mean 0.71 in flight), and `internal/api` had nothing in flight for 84 s of its 138 s window, 78.6 s of it inside the four seeding parents ("Idle gaps" in each package's `summary.md`).

The key buys nothing here: the NVD fetch makes one request (table above), and the first `Wait` never blocks. The adapter also sends the key as a request header (`internal/feed/nvd/adapter.go:192-195`), which the fixture server ignores. Removing the `t.Setenv` changes no patch. Two side effects go with it: while the test runs, any code reading `NVD_API_KEY` sees the dummy value (no caller relies on that), and without it a key set in the developer's environment would be sent to the local fixture server, which ignores it.

### Summed cost in the default run

Serial time of the seeding tests in the baseline: alert about 190 s (of a 349 s package), api 78.7 s (of 138 s), store 48.5 s (of a 76.3 s package; the three seeds ran first, one at a time, and the 699 parallel tests ran in the 25 s after them), merge 32.7 s (of 38 s), testutil 19.4 s (of 46.2 s). About 370 s, all of it wall-clock in a one-package-at-a-time run, and on the critical path of `internal/alert`, which is the longest package in CI's `Test: Other` job (`inventory-ci.md`).

## 3. Call sites

| Package | Calls | What the caller does first | What it needs from the corpus |
|---|---|---|---|
| alert (9) | `dryrun_lookback_test.go:148,424`, `dryrun_unsaved_rule_test.go:31`, `kev_fields_test.go:139`, `product_candidate_form_test.go:76`, `product_match_test.go:334,386`, `stored_conditions_test.go:24`, `watchlist_cve_test.go:223` | `NewTestDB`, then `SeedCorpus` at once; some set a fixed evaluator clock (`lookbackNow`) | org, rules, watchlists on top; three change the corpus itself: `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` ages every CVE's evaluation timestamps (`ageCorpus`, `watchlist_cve_test.go:155-160`), `TestProductMatch_CandidateFormEqualsRangeForm` and `TestProductMatch_SameAnswerOnEveryPath` ingest more patches (`product_candidate_form_test.go:75-82`, `product_match_test.go:385-392`). Each needs a writable copy of its own |
| api (4) | `check_integration_test.go:242,490`, `cves_fix_status_test.go:52`, `cves_test.go:1497` | two build an api fixture first (`newSecurityFixture`, `openapi_security_test.go:45-105`: org, users, memberships, keys, a server bound to the database); `newCompleteCheckFixture` also writes three completed feed cursors before the seed (`check_integration_test.go:39-57`), and `TestCheckIntegration_GoldenCorpusNoCursors` needs the cursors absent. The other two call `NewTestDB` and seed at once | corpus plus KEV patches, EPSS scores and freshness state added after the seed (`check_integration_test.go:243-248,428-475`); `TestGetCVEFixStatus_SeededCorpus` takes `start` after the seed and checks only that a fix's `fixed_at` is not more than an hour before it (`cves_fix_status_test.go:51-54,96-100`) |
| store (3) | `check_test.go:441,476`, `dsl_executor_test.go:325` | `NewTestDB`, then seed | read-only corpus |
| merge (2) | `material_hash_golden_test.go:27` (pins every corpus CVE's `material_hash`), `range_data_integration_test.go:102` (checks the stored ecosystems) | `NewTestDB`, then seed | the pipeline's output itself |
| testutil (1) | `seedcorpus_test.go:18` | `NewTestDB`, then seed | the helper itself |

## 4. `minFeeds` today

The plan wanted `SeedCorpus` strict: every one of the eight feeds required, a missing fixture directory a failure (`dev/plans/2026-03-15-phase10-test-fixture-corpus-plan.md:1700-1705,1789-1791`). What exists today:

- A missing fixture file or directory fails the test (`t.Fatalf` in each `fetch<Feed>Golden`), with two exceptions: a missing EPSS file is logged and skipped (`seedcorpus.go:391-393`), and a missing Red Hat detail file becomes a 404 from the fixture server (`seedcorpus.go:366-370`), which the adapter logs and skips (`internal/feed/redhat/adapter.go:469-474`).
- A feed whose adapter returns zero patches is logged and skipped (`seedcorpus.go:71-74`).
- `SeedStats.TotalCVEs` counts distinct non-empty patch CVE IDs, not stored rows, and the EPSS count is every scored row in the database, including any written before the seed (`seedcorpus.go:76-97,415-422`).
- `TestSeedCorpus` requires `FeedsSeeded >= 6` of the eight (`seedcorpus_test.go:24-31`). Its comment says GHSA "may produce 0 due to known adapter parsing issue"; that issue was fixed when the helper was added (`dev/implementation-log/2026-04-05T2031Z-phase-10-test-fixture-corpus-msrc-ghsa-adapter-fixes.md`, "SeedCorpus uses `minFeeds` threshold ... GHSA was broken until the reference fix"), so the comment is stale.

So the helper's own test lets two feeds stop producing patches. Other tests would notice some losses (the `material_hash` pins in `internal/merge/material_hash_golden_test.go:81-98` cover 71 CVEs; `internal/store/check_test.go:449-457` needs EPSS scores), but nothing checks the corpus's completeness on its own terms: per-feed advisory counts, stored CVE count, EPSS coverage. A corpus template makes a silent loss reach every test in the binary at once, so the completeness check belongs with it. The baseline gives the current expectations: 166 patches (NVD 29, MITRE 39, GHSA 12, OSV 68, KEV 10, MSRC 3, Red Hat 5), 71 distinct CVEs, 21 EPSS scores (`baseline/internal-testutil.jsonl`, the `SeedCorpus:` lines). Finding INFRA-15.

## 5. Designs considered

**(a) Corpus template database per test binary.** On first use, create `cvert_ops_corpus` from `cvert_ops_template`, seed it once through the same code path `SeedCorpus` uses, close every connection to it, and mark it `IS_TEMPLATE true ALLOW_CONNECTIONS false`. Each caller then gets `CREATE DATABASE test_<hex> TEMPLATE cvert_ops_corpus` and the same two pools as `NewTestDB`. New helper: `NewCorpusDB(t) *TestDB`. `SeedCorpus(t, db)` stays as it is for tests that verify the pipeline.

- Saves, per caller after the first: the whole seed (13 to 37 s) minus one clone (about 0.1 to 0.4 s; the corpus adds about 70 CVEs and their child rows to the template, a small fraction of its size).
- Costs one seed per binary that uses it, paid by the first caller while the others wait on the `sync.Once`.

**(b) Within `testutil` only: drop the `t.Setenv`, and fetch each feed's patches once per binary.** Dropping `t.Setenv` is a clear gain: callers can run in parallel. Caching the fetched patches saves the 5.5 s of limiter waits per call, but every caller would then share one `[]feed.CanonicalPatch` with slices and pointers inside; `merge.Ingest` or a `GoldenPatch` caller that modifies its patch would change what later callers get. A deep copy per call needs a copy function for `CanonicalPatch` that follows every field, which is a new thing to keep in step with the type; a JSON round trip is not one, because `RawPayload` is tagged `json:"-"` (`internal/feed/interface.go:95-98`). Some callers do modify the patch they get (`internal/alert/product_match_test.go:515-526`, `internal/merge/fix_first_seen_integration_test.go:53-57`, `internal/merge/version_ranges_integration_test.go:197-205`). The cache would save about 44 s of limiter waits over alert's eight later seeds (about 40% of a quiet seed, section 2) and leave the merge work. The template removes both. Not recommended for the cache; recommended for the `t.Setenv`.

**(c) Both.** (a) plus the `t.Setenv` part of (b).

## 6. Recommendation: (c), in two fix units (numbered 1 and 2 in `inventory-internal-testutil.md` section 8)

**First unit: SeedCorpus without `t.Setenv`** (INFRA-2). Delete `seedcorpus.go:184`. Its test: `TestSeedCorpus` and a `GoldenPatch(t, "nvd", ...)` call run from parallel subtests. Effect on its own: the 19 callers can call `t.Parallel`; the seeds then overlap with other tests instead of pausing the binary. The owning sessions add `t.Parallel` to their callers.

**Second unit: corpus template** (INFRA-1). `NewCorpusDB(t)` as in (a). The seeding core becomes a function that returns an error instead of calling `t.Fatalf`, so it can run outside any one test; `SeedCorpus(t, db)` wraps it with `t.Fatalf`. The `httptest` servers it starts are closed when it returns.

Two traps, both from the Astra review:

- **The corpus database must belong to the shared cluster, not to a test.** Building it with `NewTestDB(t)` would register its `DROP DATABASE` in the first caller's cleanup (`postgres.go:141-146`), and the template would disappear when that test ended. The cluster creates it on the maintenance connection, seeds it through its own pool, and closes that pool and the `*sql.DB` over it before the `sync.Once` returns.
- **No `t.Fatalf` inside the `sync.Once`.** `t.Fatalf` ends the goroutine with `runtime.Goexit`, which runs deferred calls, and `sync.Once` marks itself done in a deferred call (Go 1.27 `src/sync/once.go`). A failure halfway through the seed would leave every later caller a half-seeded template and no error. The seed returns an error, the `Once` keeps it, and every caller fails with it. The EPSS branches that today only log or call `t.Error` (a missing EPSS fixture, `seedcorpus.go:391-393`; a nil cursor, `:411-413`) become errors too.

Properties the design must keep, and how each is tested in `internal/testutil`:

| Property | How it holds | Test |
|---|---|---|
| Every test gets its own database | each call clones the corpus template | two `NewCorpusDB` databases: change CVEs, child rows, scores and org data in one; the other, and a third created afterwards, still hold the unchanged corpus; a plain `NewTestDB` is still empty |
| The corpus is what `SeedCorpus` produces today | one seeding code path for both | `TestNewCorpusDB_MatchesSeedCorpus`: database A from `NewTestDB` plus `SeedCorpus`, database B from `NewCorpusDB`; for every table in the `public` schema except `schema_migrations`, the row counts are equal and the rows of A and B as `to_jsonb(row)` sorted by text are equal. Tables are enumerated from the catalog; columns whose values are generated at write time are named in an explicit `(table, column)` list: clock-written timestamps (`cves.date_modified_canonical` and `date_match_inputs_changed` from Go's clock, `internal/merge/pipeline.go:212-220`; `date_first_seen`, `ingested_at`, `date_epss_updated` from the database's, `internal/store/queries/cves.sql:13,83,269-281`; the vendor-enrichment timestamps and random UUID, `migrations/000029_vendor_enrichment.up.sql:6,13-14`; `cve_fix_first_seen`'s `DEFAULT now()`, `migrations/000069_cve_fix_first_seen.up.sql:31`). For those, the test compares each row's nullness and normalizes generated UUIDs before sorting; every other column, fixture-derived dates included, is compared exactly. The list is checked against the catalog, so a new column with a `now()` or `gen_random_uuid()` default fails the test until it is classified. A second check compares two untouched sibling clones exactly, generated columns included: they must be byte-identical copies of one template. Inferring a column's class from its values was rejected: this host's clocks step (`dev/testing-pitfalls.md` section 16), so one outlier would misclassify a column. That covers `material_hash` and `match_inputs_hash` (the hash pins in `internal/merge/testdata/golden_material_hashes.json` cover only the first), child tables, FTS rows, `cve_sources`, raw payloads, `epss_staging` and any table a later change makes the pipeline write, without a hand-kept table list. Break test: skip the EPSS apply in the template path, see the test fail on `cves.epss_score` |
| A clone has no feed state | the seed keeps the cursors it reads and discards the EPSS cursor, as `SeedCorpus` does (`seedcorpus.go:406-442`) | `feed_sync_state` and `feed_fetch_log` are empty in a clone (part of the equivalence test, and asserted by name because `TestCheckIntegration_GoldenCorpusNoCursors` depends on it) |
| The corpus is complete | strictness moved into the test | on an empty database, pin the eight feed names, the stored CVE count, per-source advisory counts and EPSS coverage (today 166 patches, 71 CVEs, 21 scores) (INFRA-15) |
| Timestamps that tests compare with `now()` still behave | the clone's clock-written columns hold the time of the binary's first seed, earlier than the test by at most the binary's running time | no automated assertion: comparing a clone's timestamps with a later `now()` is the cross-clock comparison `dev/testing-pitfalls.md` section 16 rules out. Each adopting session checks its callers' time assumptions and lists them in its PR (section 3 names the one known case) |
| First use under parallel callers is safe | `sync.Once` with the error kept and returned to every caller, as `clusterOnce` does; `CREATE DATABASE ... TEMPLATE` of one template from many sessions at once is what `NewTestDB` already does (PostgreSQL requires only that the template has no connections) | the package-level `Once` cannot be reset, so a test that ran first would hide a cold-start defect and an injected failure would poison the rest of the binary. The preparation state is therefore a value the internal tests construct afresh, with its own template name: concurrent callers on a fresh state see one seed (counter), distinct databases with equal contents, and later clones that still work after the first callers' cleanups ran; concurrent callers on a fresh state whose seed fails halfway all get the same error and no usable template. The error path is exercised through the error-returning core, not the `t.Fatalf` wrapper |
| Sequences | the clone starts from the template's sequence values and advances on its own | advance `alert_event_feed_seq` (`migrations/000062_alert_events_feed_seq.up.sql:12-18`, the one application sequence, not used by the seed) twice in one sibling clone; the other still returns the template's next value |
| Statistics | planner statistics in `pg_statistic` are copied with the database; cumulative activity counters belong to each database and start empty | no corpus caller asserts either; the equivalence test compares table contents, not statistics, and says so |
| The template cannot be changed after it is seeded | `ALLOW_CONNECTIONS false` after the seed, with every pool and `*sql.DB` of the seed closed first | `pg_database.datallowconn` is false for `cvert_ops_corpus`, `pg_stat_activity` shows no session on it, and a connection with valid credentials is refused with PostgreSQL's "not currently accepting connections" error, not some other failure |
| Pipeline-verification tests keep direct ingestion | `SeedCorpus(t, db)` keeps its behaviour; `internal/merge`'s two tests and `TestSeedCorpus` keep calling it | unchanged tests |
| A test can still get a corpus in a non-default state | `NewCorpusDB` returns an ordinary `TestDB`; a test changes its own clone, or uses `NewTestDB` plus `SeedCorpus` or `merge.Ingest` for a different ingestion | — |

Which callers adopt `NewCorpusDB` is each package session's decision, with this default: alert 4 (its inventory, AN-1, moves the other five to two or three CVEs through `merge.Ingest`; a test that changes the corpus changes its own clone), store 3 (seed right after `NewTestDB`); api 1 at once (`TestCVEs_KEVFieldsOnSeededCorpus`), the two check-integration tests once `newSecurityFixture` can take a database (their cursors and tenant data are then written on the clone, as today); `TestGetCVEFixStatus_SeededCorpus` stays on `SeedCorpus` until its owner decides what its clock check means (open question below); merge 0; testutil 0.

**Expected saving.** Estimates from the baseline's caller durations, which include each test's own work, so they are upper bounds on what seeding costs today. A caller that moves to the template trades an empty clone plus a seed for a corpus clone, so its saving is the seed minus the difference between the two clones' cost, which the measurement runs give (`inventory-db-lifecycle.md` section 4, results: a serial corpus clone costs 0.019 s more than an empty one with the default strategy; concurrent corpus clones were not measured).

- alert: nine serial seeds (about 190 s of a 349 s package) become one seed (14 to 37 s in the baseline, and 48 s in one loaded measurement run, so not a firm bound) plus four clones, with the other five tests moved to targeted merges by the `alert-notify` session (AN-1), which must keep their negative controls (records that must stay excluded, `inventory-internal-alert.md` AN-1); about 150 to 170 s off between the two changes, a hypothesis.
- api: at first one adopter (`TestCVEs_KEVFieldsOnSeededCorpus`, 33.9 s) and three callers left on parallel `SeedCorpus`; once the check fixtures take a database, three adopters. The seeds that remain still take their own time, but beside the parallel tests rather than pausing them. About 30 to 60 s off 138 s, depending on adoption.
- store: three serial seeds (48.5 s of 76.3 s) become one seed overlapping the parallel tests; about 30 to 40 s off.
- merge: no adopter. With the `t.Setenv` gone its two seeds run beside each other and the parallel tests; the package's floor is still the slower seed (about 20 s), so about 13 to 18 s off its 38 s.

All four are hypotheses until the adopting PRs measure before and after.

**Open questions.**

- `TestGetCVEFixStatus_SeededCorpus` takes `start` after its seed and requires only that `fixed_at` is not more than an hour before it (a lower bound, no upper bound), while its message says "want first_seen during this test" (`cves_fix_status_test.go:51-54,96-100`). With a template the sighting is the binary's seed, not this test's, and the lower bound holds only while the binary has run less than an hour. If the test means "the API reports the stored first sighting", comparing with the `cve_fix_first_seen` row is exact and works on a clone; if it means "the sighting is recorded when the fix is first ingested", it should keep fresh ingestion. For the `api` session to decide.
- The template's size on disk, and its clone and drop times under contention, come from the measurement runs (`inventory-db-lifecycle.md` section 4); they decide whether `STRATEGY FILE_COPY` is worth a look.
- Why the same seed is two to eight times slower per merge-heavy feed in `internal/alert` than in `internal/store` (section 2).

Design reviewed with the Astra collaborator (`codex-collab` session `cvert-testaudit-infra`, `gpt-6.3-astra`, high effort, read-only). Turn 1: it agreed with (a) plus removing the `t.Setenv`, confirmed the 5.5 s limiter figure request by request, and supplied the two traps, the fixture-first api callers, the feed-state and sequence checks, and the `RawPayload` caveat. Turn 2 (review of this file): it replaced the value-based timestamp rule with the explicit column list, removed a cross-clock assertion, required fresh preparation state for the first-use and failure tests, and corrected the completeness, NVD-caller and saving figures.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files touched | Risk |
|---|---|---|---|---|---|---|
| INFRA-1 | performance | 369.4 s observed serial budget of the 19 seeding tests per run (alert 190, api 79, store 48.5, merge 33, testutil 19); seeding is most of it (about 13.7 s per quiet seed) | section 2 | corpus template, second unit | `internal/testutil/seedcorpus.go`, `postgres.go`, new test file | medium; equivalence test specified |
| INFRA-2 | performance | makes 19 `SeedCorpus` calls and 11 NVD `GoldenPatch` call sites serial | `seedcorpus.go:184` | delete the `t.Setenv`, first unit | `internal/testutil/seedcorpus.go`, `seedcorpus_test.go` | low |
| INFRA-15 | cannot-fail | the corpus's completeness has no check of its own: two feeds can stop producing patches and the helper's test passes | `seedcorpus.go:71-74`, `seedcorpus_test.go:24-31` | on an empty database, require all eight feeds by name and pin stored CVEs, per-source counts and EPSS coverage | `internal/testutil/seedcorpus_test.go` (and `seedcorpus.go` if a zero-patch feed becomes an error) | low; strengthens the test |
| INFRA-16 | performance | `GoldenPatch` re-runs the whole adapter fetch for each call, 22 static sites, more at run time (NVD, MITRE, KEV, OSV: no limiter waits, but archive parsing for MITRE and OSV) | `seedcorpus.go:128-143` | measure first (cost per call is in the leaf tests' durations); cache only if large, with the aliasing caveat in section 5 | `internal/testutil/seedcorpus.go` | medium |
| INFRA-17 | stale documentation | `dev/testing-pitfalls.md` section 9 gives SeedCorpus as about 10 s, from Docker start; measured about 13.7 s in a quiet package (40% limiter waits) and up to 36 s in `internal/alert` | section 2 | correct the entry with the second unit | `dev/testing-pitfalls.md` | none |
