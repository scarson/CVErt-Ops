# Delivery chunk progress columns

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (per-chunk results: migration `000068_delivery_chunks_sent`)

## What was built

| Feature | Files | Description |
|---|---|---|
| Chunk progress columns | `migrations/000068_delivery_chunks_sent.up.sql`, `.down.sql` | `notification_deliveries.chunks_sent integer NOT NULL DEFAULT 0` and `chunks_destination text NULL`. CHECK `notification_deliveries_chunks_sent_nonnegative` (`chunks_sent >= 0`) and CHECK `notification_deliveries_chunks_sent_destination` (`chunks_sent = 0 OR chunks_destination IS NOT NULL`). Down drops both constraints and both columns. |
| Migration test | `migrations/delivery_chunks_sent_test.go` | Runs down, up, up again (a retried deploy), down on real Postgres; checks column types, nullability and defaults, and that both constraints exist with the expected definitions and are validated. |

## Key implementation decisions

- **Second CHECK beyond the plan:** the schema review added `chunks_sent = 0 OR chunks_destination IS NOT NULL`, after the `notification_deliveries_last_error_pair` constraint of migration 000047. A count of sent chunks is meaningless without the destination it counts for, so resets set both columns together and progress writes require the destination.
- **Constraints added `NOT VALID` in the `ADD COLUMN` statement and validated afterwards**, as migration 000058 does for this table. The runner executes each statement in its own autocommit, so the validation scan runs under `SHARE UPDATE EXCLUSIVE` and does not block the delivery worker. `DROP CONSTRAINT IF EXISTS` before each `ADD CONSTRAINT` keeps the up file safe to rerun.
- **No index:** every read and write of the columns is by primary key. The columns are unindexed, so progress updates stay eligible for HOT updates (the table has `fillfactor = 70`).
- **Migration number 000068** leaves 000066 and 000067 free: `dev/plans/2026-12-10-feature-batch-execution.md` assigns them to the KEV fields and scoped API key plans. golang-migrate applies versions in order and accepts gaps.

## Gotchas discovered

- **A semicolon in the ABOUTME comment broke the migration** ("migration failed in line 0: chunks_destination identifies ..."): the multi-statement runner splits on every `;`, comments included (implementation-pitfalls DB-16). Reworded.

## Quality checks

- **Tests:** `go test ./migrations/ -count=1 -v` pass (8 tests). `TestDeliveryChunksSentMigration` failed before the migration files existed (file not found).
- **golangci-lint** (`./migrations/...`): 0 issues.
