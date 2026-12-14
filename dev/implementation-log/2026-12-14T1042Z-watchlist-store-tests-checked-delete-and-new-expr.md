# Watchlist store tests: checked setup error and new(expr) for string pointers

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data: the rest of U-store-1 in the files PR #369 released. Plan: `dev/plans/2026-12-14-store-watchlist-setup-strptr-plan.md`. Commit `0fcfad0d` on branch `claude/store-watchlist-setup-strptr`.

## What was built

- `TestValidateWatchlistsOwnership_DeletedWatchlist` (`internal/store/watchlist_test.go`) checks the error of the `DeleteWatchlist` call that puts the watchlist in the state under test (SD-4). #369 had moved the `CreateWatchlistItem` calls in these files, which already checked their errors, into a fixture helper; this was the only discarded setup error left (the other ignored errors are cleanup calls). `org_read_only_tx_test.go` had none.
- `strPtr` is replaced by `new(expr)` in its 35 calls (26 in `watchlist_test.go`, 8 in `watchlist_replace_test.go`, 1 in `saved_search_test.go`) and deleted (SD-6). All 35 arguments are strings (34 literals and one `string` parameter). The commit message says 25; 35 is right.

No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, the 51 tests of the three files by name.

- Case set: `diff-cases` SAME (51 cases), before from a detached worktree at `origin/dev` (`20261214T104108Z-store-wl-before`), after `20261214T104134Z-store-wl-after`.
- `--race --count 3`: PASS (`20261214T104157Z-store-wl-race3`).
- Break test: a break test for the newly checked error (asked by the orchestrator): `SoftDeleteWatchlist` given a column that does not exist (`internal/store/generated/watchlist.sql.go:302`) makes the test fail at the new check, `watchlist_test.go:608: DeleteWatchlist: delete watchlist: ERROR: column "deleted_at_broken" of relation "watchlists" does not exist`; restored with `git checkout --` (`20261214T105315Z-store-wl-break-delete`).
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
