# Three watchlist matching defects

> **Date:** 2026-12-22
> **Commits:** `5f65bbda`, `34701344` and the CPE case fix on `claude/watchlist-matching-defects`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md` (PR 2)

## What was built

| Feature | Files | Description |
|---|---|---|
| Watchlist deletion (PLAN.md §9.3) | `internal/store/watchlist.go`, `internal/store/queries/watchlist.sql` | `DeleteWatchlist` soft-deletes the list's live items in its transaction, so bound rules match nothing through it |
| CPE items (PLAN.md §9.2) | `internal/alert/dsl/compiler.go` | `WatchlistCPEMatchSQL` uses `starts_with`, for rule evaluation and the alert event listing |
| CPE items' case (PLAN.md §9.2) | `internal/api/watchlists.go`, `internal/apiclient`, `internal/alert/dsl/compiler.go` | The API and the client write an item's CPE in lower case, as NVD, MITRE, MSRC and Red Hat CPEs are stored, so an item typed with an upper-case letter matches. `WatchlistCPEPrefixSQL` folds an item stored otherwise |

## Key implementation decisions

- **The list row is updated before the items**: that update waits for an item writer holding `LockWatchlist`, and the item update, a later statement under READ COMMITTED, then sees the writer's items. With the two statements swapped, `TestDeleteWatchlist_WaitsForItemWriter` fails because the writer's item stays live.
- **Deleting a list resolves alerts**: the batch and EPSS runs re-check CVE items deleted since their cursor, so open events that those items caused resolve and the rule's channels get resolution notices. `TestWatchlistCVE_DeletedListSendsResolution` pins this with the real dispatcher.
- **An item is folded once, in a subquery**: `lower()` inside the join condition runs once per item and CPE compared, and made the whole-corpus condition 34 to 48% slower with 10 items on the synthetic data. Folded in a subquery with `OFFSET 0`, it took 6 to 8% more than no fold, with the same join order and index use.
- **No migration for stored items**: the match folds them. An item stored in mixed case does not conflict with the same CPE added in lower case, so a list can hold both until it is replaced; a CVE still gives one event per rule.
- **The client folds too**: it checks that an add's answer is the item sent and that a replace's counts cover the distinct items sent, so without the fold a mixed-case add would be reported as an unknown outcome.
- **The SPA's delete dialog keeps its text**: it says that the list and all its items are deleted, which is what happens.

## Gotchas discovered

- **`starts_with`, `^@` and `LIKE` with a joined pattern give the same plan** for the watchlist condition, on a synthetic 200,000 CVEs and 1,000,000 CPEs in PostgreSQL 18, for two candidate CVEs and for the whole corpus. On the whole corpus every form is slow with many CPE items: a list of 200 took 59 to 82 s on a busy machine, against 4 to 5 s for a list of 5. That is outside this change. A sketch that hashes on the stored CPE cut to each distinct item length (6 lengths for 200 items) took 4 s where the condition took 100 to 141 s, and selected the same number of CVEs.

## Quality checks

- **go build ./..., go vet and golangci-lint (`internal/store`, `internal/alert`, `internal/api`):** clean
- **Tests:** the watchlist tests of `internal/store` and `internal/alert` and all of `internal/alert/dsl` pass. The tests for each defect failed before its change, for the expected reason. The full suites run in CI on the pull request.
