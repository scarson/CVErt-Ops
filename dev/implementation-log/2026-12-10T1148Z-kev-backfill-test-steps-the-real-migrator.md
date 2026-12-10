# KEV backfill test steps the real migrator

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`), second review round. The reviewer
noted that `TestCveKevFieldsMigration_BackfillThroughKEVIngest` dropped and restored the KEV columns
by executing the 000066 SQL files directly, so golang-migrate's recorded version stayed at 66 the
whole time and the test never moved the database from 65 to 66 as a deploy does.

## What changed

`migrations/cve_kev_fields_backfill_test.go`:

- `newMigrator` builds golang-migrate on the test's cloned database (`testutil.TestDB.URL`) the way
  `cvert-ops migrate` (`cmd/cvert-ops/main.go`, `openMigrateDB` and `migrateUp`) and
  `internal/testutil` `migrateTemplate` do: pgx stdlib with the simple query protocol,
  `migratepg.WithInstance` with `MultiStatementEnabled`, and `iofs` over `migrations.FS`. It closes
  the migrator in `t.Cleanup`.
- `requireSchemaVersion` reads `schema_migrations` and requires the given version, not dirty.
- `upgradeFromBeforeKEVFields` asserts version 66 after the setup ingest, runs `Steps(-1)` and
  asserts 65, then `Steps(1)` and asserts 66, with the existing data checks after each step.

## Tests

The version assertions, added first while the test still ran the SQL files, failed at the step down
(`schema_migrations = version 66, dirty false; want version 65`). With the migrator both subtests
pass.

## Quality checks

- `go test ./migrations/ -count=1 -run TestCveKevFields` passes (2 tests, 2 subtests).
- `golangci-lint run --allow-parallel-runners ./migrations/...` is clean.
