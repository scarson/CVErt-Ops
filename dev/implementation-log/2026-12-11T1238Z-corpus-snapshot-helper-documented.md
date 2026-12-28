# Corpus snapshot transaction helper documented

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Follows:** `2026-12-11T1225Z-fix-status-input-read-in-one-snapshot.md` (`withCorpusSnapshotTx`, added for `Store.FixStatusInput`)

## What was built

- `dev/implementation-pitfalls.md` DB-17 (transaction helper selection): a table row for `withCorpusSnapshotTx` (sets nothing, read-only REPEATABLE READ, for several reads of global corpus tables that must see one merge state, example `FixStatusInput`), with the warning that on an org-scoped table it returns zero rows and no error. The review checklist names the helper and asks that it be used only for corpus tables.
- `CLAUDE.md`, Architecture, tenant isolation: the helper is in the transaction helper list, and the list's reference to the pitfalls file names the entry DB-17 with a short description instead of a section number that does not exist.

## Gotchas

The DB-17 table has stale rows that this change leaves alone: `withBypassTx` is listed as setting nothing, but it sets `app.bypass_rls = 'on'` (`internal/store/store.go`); no `readTx` helper exists in `internal/store` (the alert DSL's read-only transaction is `queryDSLRows` in `internal/store/dsl_executor.go`); and `withOrgSnapshotTx` is not listed. Reported to the coordinator.

## Quality checks

Documentation only; no tests run for it.
