# KEV migration test reads the cursor through the adapter's type

Follow-up to migration 000066 (`cves` KEV columns and the KEV cursor reset), from its code review.

## What changed

- `migrations/cve_kev_fields_test.go` writes the seeded KEV cursor with `json.Marshal(kev.Cursor{...})`
  and, after each up, decodes the stored cursor into `kev.Cursor` and asserts an empty
  `CatalogVersion`. If the adapter's JSON field names change, the test fails instead of the reset
  silently matching nothing.
- The ABOUTME line names the steps the test runs: down, up, up again (idempotency), down.

## Notes

- The `schema-review` skill ran on the 000066 design before the SQL was written and reported no
  failures; its one warning (a `kev_ransomware_use = true` filter scans all of `cves`) is accepted by
  the plan, since KEV holds about 1,500 CVEs.
- Recovery for a database that ran 000066 from an intermediate build of this branch and then ran KEV
  ingest before the merge wrote the new columns: once the finished build is deployed, re-run
  `UPDATE feed_sync_state SET cursor_json = cursor_json - 'catalog_version' WHERE feed_name = 'kev'`
  by hand, and the next KEV run re-emits the catalogue.

## Quality checks

`go test ./migrations/ -count=1 -run TestCveKevFieldsMigration` passes.
