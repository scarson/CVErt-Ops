# KEV backfill test starts from migration 65

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`). The reviewer noted that
`TestCveKevFieldsMigration_BackfillThroughKEVIngest` started with the database already at 000066,
so it never applied the column creation to a database holding KEV data.

## What changed

`migrations/cve_kev_fields_backfill_test.go`:

- `upgradeFromBeforeKEVFields` builds the pre-feature state and upgrades it. The current merge
  cannot write to a schema at 000065 (`UpsertCVE` names the KEV columns), so it ingests the golden
  KEV catalogue at 000066 through the wrapper adapter that drops the three fields and the cursor's
  patch version, then runs `000066_cve_kev_fields.down.sql` and asserts the columns are gone and the
  KEV `cve_sources` row, the `cves` row (`in_cisa_kev` true) and the cursor are unchanged. It then
  runs `000066_cve_kev_fields.up.sql` and asserts the three columns exist, hold their defaults on
  the existing row, and the cursor keeps only `date_released`.
- The test runs two subtests, each on its own database: the KEV ingest after the migration's cursor
  reset, and the KEV ingest after a KEV job of the previous binary stores its cursor over the reset
  one (the rolling-upgrade case from the patch-version fix). Both assert the columns are filled, the
  source row holds the KEV keys, the cursor carries a patch version, and a MITRE merge keeps the
  values.
- Helpers `readKEVCursor` and `kevSourceHasKEVFields`; the doc comment no longer says the database
  is already at 000066.

## Tests

The test covers existing behaviour and passed on first run. Break-test: with the up file's cursor
reset removed, both subtests fail at the after-up cursor assertion; the file was restored with
`git checkout`.

## Quality checks

- `go test ./migrations/ -count=1 -run TestCveKevFields` passes (2 tests, 2 subtests).
- `golangci-lint run --allow-parallel-runners ./migrations/...` is clean.
