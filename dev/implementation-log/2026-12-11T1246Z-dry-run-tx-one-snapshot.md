# Dry-run transaction reads one snapshot (REPEATABLE READ)

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (codex review round 1: the dry-run's two queries could see different snapshots).

## What was built

| Change | Where |
|---|---|
| `store.OrgReadOnlyTx` begins its transaction with `sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}`, as `withOrgSnapshotTx` does. At Read Committed each statement took its own snapshot, so a merge committed between the dry-run's whole-corpus query and its look-back query could make the look-back's `total` exceed `match_count`. The doc comment states the one-snapshot property and why the dry-run needs it. | `internal/store/store.go` |
| `TestOrgReadOnlyTx_ZeroTimeoutKeepsTheConnectionDefault` also asserts `transaction_isolation` is `repeatable read`. | `internal/store/org_read_only_tx_test.go` |
| `TestOrgReadOnlyTx_StatementsShareOneSnapshot`: inside the transaction, a first statement counts a watchlist's items (0), the test then commits an item through `Store.CreateWatchlistItem` on another pool connection, and a second statement must still count 0. Deterministic: the concurrent write runs synchronously between the two statements. | `internal/store/org_read_only_tx_test.go` |
| `TestDryRunTx_ScopesToTheOrgWithoutBypassAndSetsTheTimeout` asserts the dry-run transaction's isolation level too. | `internal/alert/dryrun_tx_test.go` |
| `dryRunTx`'s doc comment, PLAN.md §10.6 (dry-run transaction and limits) and the implementation-pitfalls transaction-helper table and dry-run entry name the isolation level. | `internal/alert/dryrun_tx.go`, `PLAN.md`, `dev/implementation-pitfalls.md` |

## Decisions

- The snapshot test writes `watchlist_items` through a store method rather than changing a CVE: it needs no merge pipeline and no seeded corpus, and the property under test belongs to the transaction helper, not to the CVE tables.
- JIT was not turned off in `OrgReadOnlyTx`, unlike `withOrgSnapshotTx`: that setting answers a measured cost of the version-check lookups, and the dry-run has no such measurement.

## Gotchas

- None.

## Quality checks

- Red first: the isolation assertion failed (`read committed`), and the snapshot test failed (the second statement counted 1).
- `go test ./internal/store/ -count=1 -run 'OrgReadOnlyTx|SetStatementTimeout'`: pass.
- `go test ./internal/alert/ -count=1 -run 'DryRun|Lookback'`: pass (54.2 s).
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/store/...`: 0 issues.
