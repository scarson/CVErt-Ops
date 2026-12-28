# Migration 000066 adds KEV columns to cves

> **Date:** 2026-12-10
> **Branch:** `claude/kev-first-class-fields-b85c7c`
> **Plan:** `dev/plans/2026-12-10-kev-first-class-fields-plan.md` (CISA KEV ransomware use, date
> added and due date as CVE columns), Task 2

## What was built

| Feature | Files | Description |
|---|---|---|
| KEV columns on `cves` | `migrations/000066_cve_kev_fields.{up,down}.sql` | `kev_ransomware_use bool NOT NULL DEFAULT false`, `kev_date_added timestamptz`, `kev_due_date timestamptz`. No index. Down drops the three columns. |
| Backfill through the feed | same up file | `UPDATE feed_sync_state SET cursor_json = cursor_json - 'catalog_version' WHERE feed_name = 'kev'`, so the next KEV run emits the whole catalogue and the merge fills the columns (cursor finding: `2026-12-10T1023Z-kev-cursor-reset-that-forces-a-full-catalogue-emit.md`). |
| Migration test | `migrations/cve_kev_fields_test.go` | `TestCveKevFieldsMigration`: down, seed `kev` and `nvd` cursors that both hold `catalog_version`, up twice, then down. Checks column types, nullability and defaults, that only the KEV cursor loses `catalog_version` and keeps `date_released`, and that down removes the columns. |
| sqlc output | `internal/store/generated/models.go`, `cves.sql.go` | `generated.CVE` gains `KevRansomwareUse`, `KevDateAdded`, `KevDueDate`. sqlc expands `SELECT *` in `GetCVE` and `ListCVEs`, so both now read the three columns. |

## Key implementation decisions

- **No `-- migrate:no-transaction` marker** — the file creates no index. The migrate command runs
  every file statement by statement in autocommit (`MultiStatementEnabled`), so the marker is only
  a note for `CONCURRENTLY` files. Both up statements are safe to repeat (`ADD COLUMN IF NOT EXISTS`,
  removing an absent key), which the test checks by running up twice.
- **Down does not restore `catalog_version`** — a missing version only causes one extra full
  re-emit, which the merge treats as an ordinary re-ingest.

## Gotchas discovered

- **Applying 000066 before the KEV adapter emits the new fields spends the reset** — the next KEV
  run re-emits the catalogue without the KEV values, stores CISA's version again, and later runs
  skip the records. This matters only for a database migrated from a build of this branch that
  stops between this task and the adapter change. The branch ships the migration and the adapter
  change together, and the binary requires the schema at exactly the latest version.

## Quality checks

- **go build ./...:** clean.
- **golangci-lint (`./migrations/...`):** 0 issues.
- **Tests:** `go test ./migrations/ -run 'TestCveKevFieldsMigration|TestLatestVersion'` passes
  (4 tests). The test first failed with `open 000066_cve_kev_fields.down.sql: file does not exist`.
  `go test ./internal/store/ -run 'TestGetCVE_'` passes against the regenerated `GetCVE`.
