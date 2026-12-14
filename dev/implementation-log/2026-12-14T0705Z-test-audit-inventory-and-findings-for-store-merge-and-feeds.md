# Test audit: inventory and findings for store, merge and feeds

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-store-data-86fe3f`
> **Campaign:** `dev/test-suite-audits/2026-12-14/` (rules in `CAMPAIGN.md` in the orchestrator's copy; this branch adds the `store-data` area's inventory files)

## What was built

| Item | Files | Description |
|---|---|---|
| Inventory and findings, `internal/store` | `dev/test-suite-audits/2026-12-14/inventory-internal-store.md` | shape, measured time, helpers, tests a broken implementation passes, placement, findings SD-1 to SD-14, fix units |
| Inventory and findings, `internal/merge` | `inventory-internal-merge.md` | findings SD-30 to SD-35 |
| Inventory and findings, `internal/ingest` | `inventory-internal-ingest.md` | findings SD-40 to SD-43 |
| Inventory and findings, feed packages | `inventory-internal-feed.md` | per-adapter table, findings SD-50 to SD-60, the area's helper requests H-1 to H-7 for the `infra` session |
| Inventory and findings, small packages | `inventory-store-data-small.md` | `migrations`, `dbutil`, `version`, `ecosystem`, `fixstatus`, `capture-feeds`; findings SD-20 to SD-22 |

No test or production code changed. No test was run: the time sections come from the orchestrator's baseline logs, read with the toolsmith `test-timing-report` tool.

## Key findings

- **`SeedCorpus` sets the serial phase of two packages.** In `internal/store` (76.3 s) the serial phase is 48.5 s and consists of the three `SeedCorpus` callers; in `internal/merge` (38.1 s) two `SeedCorpus` callers take 28.5 s of a 35.5 s serial phase. One call is about 13 s on this host: 166 merges at about 45 ms each plus about 5.5 s of MSRC and Red Hat rate-limiter waits. Seeding the corpus once per test binary into a template database (helper request H-1) is the largest saving found in the area.
- **The NVD key that makes every `SeedCorpus` and `GoldenPatch("nvd")` caller serial buys nothing.** The NVD golden fixture is one page, and a burst-1 limiter lets the first request through at once, so `t.Setenv("NVD_API_KEY", ...)` in `internal/testutil/seedcorpus.go` and `internal/feed/epss/golden_test.go` changes no timing. It only forbids `t.Parallel`.
- **Real rate limiters in feed tests:** about 13.6 s of package wall-clock across `redhat` (5.0 s of 5.2 s), `msrc` (4.0 s of 4.2 s), `ghsa` (1.0 s) and others. In-package tests already swap in `rate.Inf`; the external golden tests cannot reach the unexported field, which a test-only `export_test.go` would fix.
- **`internal/ingest` and `internal/feed/epss` run almost entirely serial.** In `ingest` 47 of 51 tests have no `t.Parallel`, though only the log-capturing and registry tests need to be serial.
- **Tests that a broken implementation passes**, found with Astra and confirmed in the source: `TestWithBypassTx_SetsSessionVar` queries through the superuser pool, so it passes whatever the bypass helper sets; `TestOrgTx_FailClosed` discards its membership setup error and would pass on an empty table; several store tests assert only `err == nil`.
- **36 public store methods have no direct test anywhere**; they are reached only through HTTP handlers.

## Review with Astra

Two `codex-collab` turns (`cvert-testaudit-store-data`, `gpt-6.3-astra`, high effort): an independent read of `internal/store`, `migrations` and `dbutil`, then a review of all five files. Corrections taken in from the review:

- `TestApply_WaitsForMergeAdvisoryLock` counts ungranted advisory locks across the whole cluster, so the EPSS tests can be made parallel only after that query is scoped to the test's database and key.
- Folding `TestIngest_OSVAdvisoriesAllSurviveInAnyOrder` into one database needs unique source IDs per permutation, not only unique CVE IDs: the merge moves an advisory ID already bound to another CVE.
- Lowering `deadlock_timeout` with `ALTER DATABASE` does not reach the rebuild's already-open pool; that finding is no longer proposed.
- Replacing `After` with `!=` in the cross-transaction timestamp tests would weaken them; the proposal is to backdate the baseline row instead.
- A corpus template (H-1) must outlive its first caller and close its pools before cloning; two `internal/api` callers must keep a fresh seed or clone before their fixture.
- The fix units were not file-disjoint; they are now grouped in waves, with no shared file inside a wave.

## Gotchas discovered

- `start_s` in `test-timing-report`'s `tests.tsv` is the `run` event, so a parallel test appears to start at 0 s; its `paused_s` column shows when it actually ran. The serial phase is easiest to read from "time with exactly one test in flight".
- `t.Fatalf` inside `httptest` handler functions (`internal/feed/generic/adapter_test.go`) runs off the test goroutine; it records the failure but ends only the handler goroutine.

## Quality checks

- Docs-only change. No build, lint or test run was needed or made.
