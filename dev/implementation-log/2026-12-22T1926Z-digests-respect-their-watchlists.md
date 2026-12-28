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
| Digest run | `internal/store/scheduled_report.go` | The CVEs are read before any row is locked; `DigestRun.Claim` locks the report and checks that it has not changed |
| Retries | `internal/notify/digest_retry.go` | A report whose run fails waits 1 minute, doubling up to an hour |
| Report API | `internal/api/reports.go` | Ownership check of `watchlist_ids`, `next_run_at` kept when the schedule does not change, fuller audit states |

## Key implementation decisions

- **No equality join.** The plan joined the items on a folded key. The planner expects one item from a list of any size (implementation-pitfalls.md DB-30) and chose bad plans; see the measurements. The CPE branch is the condition rules use, `watchlistsCPEMatchSQL`. The package branch, `watchlistsPackageMatchSQL`, has the same shape: a stored package is compared with the items' different ecosystems and looked up by (ecosystem, folding rule, folded name) in a hash of the items. It stands beside the CPE condition so that the rule compiler can use it.
- **The result equals the rule's condition exactly,** not approximately: a test compares both with the comparison written out, over 25 lists.
- **An empty scope never widens.** Whether the lists hold a live item is read before the CVE query. If not, the digest says so, or a warning is logged when the report sends no empty digests.
- **The run supplies the org and the lists.** `DigestRun.CVEs` overwrites both with its report's, because the transaction bypasses RLS and only the statement's own `org_id` conditions keep another org's lists out.
- **The ownership check runs before the PATCH's transaction.** A list deleted between the two is stored as if it had been deleted right after the PATCH. It matches nothing either way.
- **Read, then claim, in one transaction.** A run first takes an advisory lock for the report, which only digest runs use, and reads the CVEs. `Claim` then locks the report and org rows and compares `last_run_at`, `severity_threshold`, `watchlist_ids` and `rescan_sent_cves` with what the run started from. If one differs, or the report is no longer due, the run is dropped. Deliveries and the advance still commit together, so a digest is neither sent twice nor lost. A run whose report is edited meanwhile has wasted its query.
- **Failing reports wait.** The longest-due reports run first, 10 per tick, so 10 reports that always fail kept a worker from running any other. The waits are in memory. A column would survive restarts and be shared by workers, but needs a migration, and a restart costs one attempt per report.
- **A panic in a digest run is an error of that report.** It ended the process, and again after each restart, because the report stayed due.
- **`next_run_at` follows changed values, not sent fields.** The plan (PR 4) says to recalculate when a PATCH sends a schedule field. A client that sends the whole report back while a run was due then skipped that run.
- **The matching set is hashed,** with the cast of DB-30. A digest covers the newest CVEs, which the statistics often do not reach. PostgreSQL then expected one or two and compared each with every matching ID.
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
- `watchlistsCPEStartSQL` before the CPE condition, on 200,000 CVEs and 1,000,000 CPEs with a fifth of them of one vendor, CPU s without / with it: 40 items of 40 lengths 2.5 / 0.4 over 8 days and 13 / 0.6 over the whole corpus; 2,000 items of 20 lengths 1.4 / 0.5 and 6.8 / 1.2. It gains nothing, and costs up to 0.5 s over 8 days, when the list also holds an item as short as `cpe:2.3:a:`. The table above was measured without it.
- Statistics that end before the digest's period, 5,000 changed CVEs above the severity threshold and a list of 19,000 CVE items: cancelled at 30 s with a bare `IN`, under 0.5 s with the set hashed. In 72 cases (lists of 1 to 40,000 items; statistics fresh, from 500 CVEs, or ending before the period; one period or the whole corpus) the cast had the set hashed each time. The slowest took 16 s.
- Before the first ANALYZE after a large import, the planner can test every stored package instead of only those of the changed CVEs: 15 to 26 s for 200,000 packages and 60 ecosystems, against 1.2 s. An `OFFSET 0` prevents it. It is not used: the cost is never more than that of a digest over the whole corpus, and ANALYZE ends it.
- The equality join, over 5,002 CVEs: cancelled at 100 s for the 1,500 CPE items, and 14.9 s elapsed for 200 packages.

## Gotchas discovered

- **A delivery's foreign key takes a lock on its report's row,** so an insert waits for a digest run of that report from its claim on.
- **The generated digest query had a caller outside the store,** a merge test. `go build` does not show it; `go vet ./...` does.

- **`t.Fatal` inside a `RunDueDigest` callback leaves its transaction open,** and closing the test database then waits for it until the test binary's timeout. Return an error from the callback.

## Quality checks

- 35 deliberate faults in the digest run, its query, the retries and the report API each make a test fail.
- The digest's set, the rule condition and a third version written in Go gave the same CVEs over 120 random sets of lists (25,415 matches). That test was temporary.

## Not addressed

- **Rules keep the slow package condition.** `watchlistExpr` can use `watchlistsPackageMatchSQL`; that needs its own measurements for one and two candidates.
- **The query was not measured on a kept full ingest** (PLAN.md §18).
- **Nobody tells the org that its report always fails.** It is tried again every hour, with an error in the log each time, and its period grows.
- **A report that a PATCH repairs can wait up to an hour for its next try,** since the PATCH does not reach the worker's memory.
- **A digest does not say that one of its lists was deleted** when another still has items.
- **A long digest keeps a transaction open,** and with it one connection and a snapshot that holds back vacuum.
