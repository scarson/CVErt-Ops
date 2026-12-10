# KEV backfill test migrates to explicit versions

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope); merge of `origin/dev` (KEV first-class fields, migration 000066) into this branch, which adds migration 000067

## What was built

| Change | Files | Description |
|---|---|---|
| Test fix | `migrations/cve_kev_fields_backfill_test.go` | `upgradeFromBeforeKEVFields` asserted the database started at version 66 and moved with `m.Steps(-1)` and `m.Steps(1)`. With migration 000067 on top, the database starts at 67 and one step down lands on 66, so both `TestCveKevFieldsMigration_BackfillThroughKEVIngest` subtests failed ("schema_migrations = version 67 ... want version 66"). The test now asserts the database starts at `migrations.LatestVersion()` and migrates with `m.Migrate(65)` and `m.Migrate(66)`, so later migrations come down first and the test keeps working as more are added. |

## Gotchas discovered

- A migration upgrade test that moves by relative steps from "latest" breaks as soon as a later migration lands. Migrating to explicit versions does not.

## Quality checks

- `go test ./migrations/ -count=1 -run 'TestCveKevFieldsMigration|TestAPIKeyScope'`: ok.
