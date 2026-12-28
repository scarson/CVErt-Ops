# Migration 66 files gain ABOUTME lines

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`), second review round.

## What changed

`migrations/000066_cve_kev_fields.up.sql` and `.down.sql` start with two `-- ABOUTME:` lines and a
blank line, in the format of the other migration files that carry them (000004 to 000057). The up
file's lines say it adds the three KEV columns and removes `catalog_version` from the KEV feed
cursor so the next KEV run fills them; the down file's say it drops the columns and leaves the
cursor as it is. The lines hold no semicolons, since the migration runner splits files on them.

## Quality checks

`go test ./migrations/ -count=1 -run TestCveKevFields` passes (the test migrator and the template
database both apply the edited files).
