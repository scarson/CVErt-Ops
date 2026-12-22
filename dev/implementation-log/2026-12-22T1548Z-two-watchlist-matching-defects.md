# Two watchlist matching defects

> **Date:** 2026-12-22
> **Commits:** `5f65bbda`..`00e0bdd5` on `claude/watchlist-matching-defects`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md` (PR 2)

## What was built

| Feature | Files | Description |
|---|---|---|
| Watchlist deletion (PLAN.md §9.3) | `internal/store/watchlist.go`, `internal/store/queries/watchlist.sql` | `DeleteWatchlist` soft-deletes the list's live items in its transaction, so bound rules and reports match nothing through it |
| CPE items (PLAN.md §9.2) | `internal/alert/dsl/compiler.go` | `WatchlistCPEMatchSQL` uses `starts_with`, for rule evaluation and the alert event listing |

## Key implementation decisions

- **The list row is updated before the items**: that update waits for an item writer holding `LockWatchlist`, and the item update, a later statement under READ COMMITTED, then sees the writer's items. With the two statements swapped, `TestDeleteWatchlist_WaitsForItemWriter` fails because the writer's item stays live.
- **Deleting a list resolves alerts**: the batch and EPSS runs re-check CVE items deleted since their cursor, so open events that those items caused resolve and the rule's channels get resolution notices. `TestWatchlistCVE_DeletedListSendsResolution` pins this with the real dispatcher.
- **The SPA's delete dialog keeps its text**: it says that the list and all its items are deleted, which is what happens.

## Gotchas discovered

- **`starts_with`, `^@` and `LIKE` with a joined pattern give the same plan** for the watchlist condition, on a synthetic 200,000 CVEs and 1,000,000 CPEs in PostgreSQL 18, for two candidate CVEs and for the whole corpus. On the whole corpus every form is slow with many CPE items: a list of 200 took 59 to 82 s on a busy machine, against 4 to 5 s for a list of 5. That is outside this change.

## Quality checks

- **go build ./..., go vet and golangci-lint (`internal/store`, `internal/alert`, `internal/api`):** clean
- **Tests:** the watchlist tests of `internal/store` and `internal/alert` and all of `internal/alert/dsl` pass. The tests for both defects failed before the change, for the reasons the plan gives. The full suites run in CI on the pull request.
