# Digests respect their report's watchlists

> **Date:** 2026-12-22
> **Commits:** on `claude/digest-watchlist-scope`
> **Plan:** PR 5 of `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Set of CVEs that watchlists match | `internal/alert/dsl/watchlist_set.go`, `compiler.go` | `WatchlistCVESetSQL`, for statements over thousands of changed CVEs |
| Digest query | `internal/store/digest_query.go` | One statement built in Go, with and without watchlists; it replaces the sqlc query |
| Digest runner | `internal/notify/digest.go`, `worker.go` | Payload `scope`, texts for empty scopes, long statement timeout, a goroutine beside the worker's loop |
| Report API | `internal/api/reports.go` | Ownership check of `watchlist_ids`, `next_run_at` kept when the schedule does not change, fuller audit states |

## Key implementation decisions

- **No equality join.** The plan joined the items on a folded key. The planner expects one item from a list of any size (implementation-pitfalls.md DB-30) and chose bad plans; see the measurements. The CPE branch is the condition rules use, `watchlistsCPEMatchSQL`. The package branch, `watchlistsPackageMatchSQL`, has the same shape: a stored package is compared with the items' different ecosystems and looked up by (ecosystem, folding rule, folded name) in a hash of the items. It stands beside the CPE condition so that the rule compiler can use it.
- **The result equals the rule's condition exactly,** not approximately: a test compares both with the comparison written out, over 25 lists.
- **An empty scope never widens.** Whether the lists hold a live item is read before the CVE query. If not, the digest says so, or a warning is logged when the report sends no empty digests.
- **The run supplies the org and the lists.** `DigestRun.CVEs` overwrites both with its report's, because the transaction bypasses RLS and only the statement's own `org_id` conditions keep another org's lists out.
- **The ownership check runs before the PATCH's transaction.** A list deleted between the two is stored as if it had been deleted right after the PATCH. It matches nothing either way.
- **A shutdown cancels a digest,** unlike a delivery: a cancelled run is rolled back and its report stays due.
- **`cve_id` is the last sort key,** so which 500 CVEs a digest lists is defined.

## Measurements

PostgreSQL 18, synthetic corpus of the design: 1,000,000 CVEs, 1,780,000 package rows, 1,760,000 CPE rows; application role, `jit` off, no parallel workers, one run per cell. The machine was shared, with a load average of 20 to 36, so CPU time (user + system) says more than elapsed time. CPU s / elapsed s:

| List | 1 day (5,002 CVEs) | 8 days (25,000) | 40 days (300,000) | whole corpus |
|---|---|---|---|---|
| no watchlist | 0.02 / 0.06 | 0.05 / 0.17 | 0.58 / 1.6 | 2.5 / 16 |
| 80 items | 0.51 / 2.4 | 0.62 / 2.7 | 6.3 / 29 | 8.2 / 58 |
| 10,000 items (8,000 packages, 1,500 CPEs, 500 CVEs) | 0.41 / 1.4 | 0.75 / 3.2 | 9.0 / 58 | 12.2 / 53 |
| 200 packages | 0.17 / 0.56 | 0.38 / 1.9 | not run | 7.8 / 44 |
| 1,500 CPEs of 80 lengths | 0.25 / 0.63 | 0.72 / 4.2 | not run | 23 / 132 |
| 4,800 packages of 48 ecosystems | 0.38 / 1.6 | 1.6 / 6.3 | not run | 51 / 223 |

- Time follows the number of different ecosystems and CPE lengths, not the number of items. The last two rows ran with a longer timeout. With `DB_LONG_STATEMENT_TIMEOUT_MS` at 120 s both were cancelled over the whole corpus on this machine.
- An earlier round at a load average of 36 to 50 gave 7.3 s for 8 days with 10,000 items (1.2 s of CPU time) and 82 s for the whole corpus.
- The plan of the 10,000 items has a hashed SubPlan on both keys. No nested loop has `watchlist_items` as an inner side.
- The equality join, over 5,002 CVEs: cancelled at 100 s for the 1,500 CPE items, and 14.9 s elapsed for 200 packages.

## Gotchas discovered

- **A digest run locks its report's row,** so a test that inserts a delivery of that report waits for the run. The test that claims go on during a digest uses a second report.
- **The generated digest query had a caller outside the store,** a merge test. `go build` does not show it; `go vet ./...` does.

## Not addressed

- **Rules keep the slow package condition.** `watchlistExpr` can use `watchlistsPackageMatchSQL`; that needs its own measurements for one and two candidates.
- **The query was not measured on a kept full ingest** (PLAN.md §18).
- **A digest holds locks for as long as its query runs:** the report's row, and a share lock on the org's row. A PATCH of the report, or an update of the org, waits for it.
- **A report whose query always times out is tried again on every tick.** An error is logged each time.
