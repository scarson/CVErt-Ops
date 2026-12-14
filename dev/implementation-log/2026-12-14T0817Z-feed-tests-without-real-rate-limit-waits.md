# Feed tests without real rate-limit waits; EPSS DB tests in parallel

> **Date:** 2026-12-14
> **Branch:** `claude/feed-tests-real-rate-limits`
> **Plan:** `dev/plans/2026-12-14-feed-tests-real-rate-limits-plan.md`
> **Campaign:** test-suite audit 2026-12-14, unit U-feed-1 (SD-50 to SD-53 of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md`)

## What was built

| Change | Files | Description |
|---|---|---|
| Unlimited adapters for the external golden tests | `internal/feed/redhat/export_test.go`, `internal/feed/msrc/export_test.go`, both `golden_test.go` | `NewUnlimited` returns `New(client)` with `rate.Inf`; the golden tests use it. No golden assertion, fixture or test name changed. |
| Pins of the production limiters | `redhat`, `msrc`, `ghsa` `adapter_test.go` | `TestNew_RateLimitIsOneRequestPer500ms` (Red Hat) and `TestNew_RateLimitIsOneRequestPerSecond` (MSRC, GHSA) check the interval and burst 1 of the limiter `New` builds, so the configuration the golden tests no longer exercise stays covered (the orchestrator's condition for the golden change). |
| Unit tests without the real limiter | `msrc/adapter_test.go` (`TestFetch_Success`, `TestFetch_CSAFHTTPError`), `ghsa/adapter_test.go` (`TestFetch_OnePagePerCall`) | set `rate.Inf` after `New`, as the files' fixtures already do |
| EPSS DB tests in parallel | `epss/apply_batch_integration_test.go`, `epss/golden_test.go` | `TestApply_WaitsForMergeAdvisoryLock` counts only this database's waiters on the CVE's merge key; it and `TestApply_ConcurrentFirstIngestKeepsScore` run in parallel; `seedNVDForEPSS` no longer sets `NVD_API_KEY` (one fixture page, so the key changed no timing) and `TestApply_GoldenFiles` runs in parallel. Its client wraps the fixture transport in `withoutNVDAPIKey`, which deletes the `apiKey` header on a clone of each request, so a developer's ambient `NVD_API_KEY` never reaches the fixture server (commit `ef6b97a1`; the test passed with `--env NVD_API_KEY=would-leak-if-sent`) |

## Measured (whole package through `test-targeted`, before and after within minutes)

| Package | Before | After |
|---|---|---|
| `internal/feed/redhat` | 5.29 s | 0.32 s |
| `internal/feed/msrc` | 4.22 s | 0.26 s |
| `internal/feed/ghsa` | 1.21 s | 0.32 s |
| `internal/feed/epss` | 16.81 s | 15.63 s |

EPSS is dominated by container start, which varied between the runs (first DB test 7.71 s before, 10.56 s after). Excluding it, the rest of the run took 6.5 s before and 3.9 s after, with the three newly parallel tests overlapping.

## Gotchas discovered

- The EPSS apply takes the merge lock in the batch path (`q.LockCVEAdvisoryKeys`, `internal/feed/epss/adapter.go:375-377`); `adapter.go:437` is only the per-row fallback. A break test must remove the batch lock.
- `pg_locks` is server-wide, and the server is shared by the test binary's databases: a lock-wait check must filter by database and key once tests run in parallel.

## Quality checks

- Case sets (`test-targeted diff-cases`, before vs after per package): nothing removed, no status change; added only the three pin tests.
- Break tests, each restored with `git checkout --`: limiter intervals changed in the three adapters (each pin test red); EPSS batch lock removed (`TestApply_WaitsForMergeAdvisoryLock` red with "Apply finished while the merge lock was held").
- `golangci-lint run --allow-parallel-runners` on the four packages: 0 issues.
- Astra plan review (turn 5): one correction, applied. Astra PR review (turn 6): no findings on the code; it confirmed `withoutNVDAPIKey` clones without mutating the request, and asked for the plan and this entry to be brought up to date, which they are.
