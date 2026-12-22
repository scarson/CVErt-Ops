# CPE watchlists: large lists and CPE URIs

> **Date:** 2026-12-22
> **Commits:** on `claude/cpe-watchlist-matching`
> **Plan:** none; follows the measurements in `2026-12-22T1548Z-two-watchlist-matching-defects.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| CPE names stored as CPE 2.3 (PLAN.md Appendix A.2) | `internal/feed/cpe.go`, the Red Hat and MITRE adapters | `feed.NewAffectedCPE` converts a CPE 2.2 URI to a formatted string by NISTIR 7695 |
| CPE watchlist condition for large lists (PLAN.md §9.2) | `internal/alert/dsl/compiler.go`, `types.go` | A CPE is cut to each of the items' lengths and looked up in a hash of the items; without candidate IDs, only a CPE that starts as some item does |

## Key implementation decisions

- **Which feeds send URIs.** Red Hat sends nothing else, and the CVE record format allows them in `affected[].cpes`. NVD sends formatted strings. OSV, GHSA, KEV, CSAF and custom feeds give no affected CPEs. MSRC puts product display names in that field, which are no CPE names of either form; that is a separate defect.
- **A malformed value is left out and logged,** not stored as sent: nothing could match it, and it would enter the material hash.
- **Red Hat's vendor enrichment keeps CPEs as sent.** `internal/fixstatus` reads release names from the `cpe:/o:redhat:` form there.
- **Hash pins.** Two golden pins changed, CVE-2025-14174 and CVE-2026-27962. The patches of the Red Hat, MITRE, NVD and MSRC golden fixtures were dumped with the adapters before and after: these two Red Hat patches differ, in `affected_cpes` alone, with the same number of CPEs (15 and 1).
- **Stored rows convert when their record is next fetched and merged.** Their material hash changes then, once, and rules see the CVE as changed. Both feeds read only changed records after their first full read, so an older record can keep its URIs for good. `docs/deployment/upgrading.md` says how to read everything again.
- **One comparison for every caller.** `watchlistCPEStartSQL` cuts a stored CPE to a length. `WatchlistCPEMatchSQL` compares it with one item (alert event listing), and `watchlistsCPEMatchSQL` looks it up among all items (rules). A test compares the rule with `starts_with` written out.
- **`OFFSET 0` depends on whether the statement has candidate IDs.** implementation-pitfalls.md DB-30 has the reasons and the forms that were measured and dropped.
- **The set form for digests** (Task 5.1 of `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`) can use `watchlistsCPEMatchSQL("cac")` as its CPE branch: `SELECT cac.cve_id FROM changed ch JOIN cve_affected_cpes cac ON cac.cve_id = ch.cve_id WHERE <condition>`. The equality join that the plan describes ran past 100 s for 200 items and 5,000 CVEs on the data below, where this took 0.2 s of CPU time.

## Measurements

PostgreSQL 18 with 200,000 CVEs, 1,000,000 CPEs and 400,000 package rows, on a busy machine. Before / after. For 1 and 2 candidates: the lowest elapsed time of 27 interleaved runs, in milliseconds. Otherwise: CPU seconds of one `EXPLAIN (ANALYZE, BUFFERS)` run.

| List | 1 CVE | 2 CVEs | 5,000 CVEs | all CVEs |
|---|---|---|---|---|
| no item | 0.15 / 0.16 | 0.15 / 0.20 | 0.05 / 0.02 | 0.08 / 0.13 |
| 1 CPE item | 0.16 / 0.26 | 0.18 / 0.28 | 0.72 / 0.07 | 0.49 / 0.88 |
| 10 CPE items | 0.23 / 0.27 | 0.29 / 0.32 | 4.3 / 0.13 | 4.4 / 2.7 |
| 200 CPE items | 1.2 / 0.61 | 2.3 / 0.62 | 85 / 0.21 | 109 / 4.3 |
| 2,000 CPE items, 7 lengths | 20 / 13 | 28 / 5.4 | not run / 0.23 | not run / 4.2 |
| 2,000 CVE items | 0.16 / 0.23 | 0.19 / 0.23 | 0.02 / 0.03 | 0.09 / 0.16 |
| 200 package items | 1.1 / 1.1 | 2.0 / 2.1 | 78 / 82 | not run |

These times are for the form without `watchlistsCPEStartSQL`, whose CPU time over all CVEs follows the number of different item lengths: 2,000 items of 24 lengths took 14.6 s. The lists of the table have few different lengths, but the 243 products in the NVD golden fixtures have names of 41 lengths. `watchlistsCPEStartSQL` was added for that. A second data set of the same size, with 20,000 products whose names have 40 lengths, gave these CPU seconds over all CVEs (no candidate IDs, up to 5,001 rows):

| List | before | without the start test | with it |
|---|---|---|---|
| 1 CPE item | 0.47 | 0.78 | 0.41 |
| 5 items, 5 lengths | 1.5 | 1.8 | 0.36 |
| 40 items, 40 lengths | stopped at 10.5 | 13 | 0.40 |
| 200 items, 35 lengths | not run | 13 | 0.67 |
| 2,000 items, 41 lengths | not run | 17 | 1.4 |
| 40 items, 40 lengths, and the item `cpe:2.3:h:` | not run | 14 | 15 to 18 |

With 5,000 candidates, where the start test is left out, 40 items of 40 lengths took 0.51 s and 2,000 items of 41 lengths 0.46 s.

The IDs selected before and after were the same in every cell where both ran.

## Gotchas discovered

- **The first version of the change slowed lists without CPE items.** A lookup per CVE alone took a whole-corpus query with a list of CVE items from 0.08 s to 1.1 s. The condition now tests once whether the lists hold a CPE item.
- **NISTIR 7695's pseudocode for an unescaped dot advances the index twice.** Its examples were followed instead.

## Not addressed

- **Package items have the same cost.** With 200 package items and 5,000 candidates the package branch compares every item with every stored package.
