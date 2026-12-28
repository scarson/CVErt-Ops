# Add alert_events.fanout_payload column, constraint and pending index

> **Date:** 2026-12-14
> **Commits:** `8c55d7e2` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 1 Task 1 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Schema (one migration)")

## What was built

| Feature | Files | Description |
|---|---|---|
| Migration 000071 | `migrations/000071_alert_events_fanout_payload.up.sql`, `.down.sql` | Nullable `jsonb` column `alert_events.fanout_payload` with a column comment, the check `alert_events_fanout_payload_not_suppressed` (`fanout_payload IS NULL OR NOT suppress_delivery`, added `NOT VALID` and then validated), and the partial index `alert_events_fanout_pending_idx ON (last_fired_at, id) WHERE fanout_payload IS NOT NULL AND last_match_state`, built `CONCURRENTLY` in a no-transaction file. The down file drops all three, each `IF EXISTS` |
| Migration tests | `migrations/alert_events_fanout_payload_test.go` | Down then up over existing events (both get null, a payload on the suppressed event fails with SQLSTATE 23514 on the constraint, on the other it succeeds), down/up/up/down/up with the schema checked after each step, and an up over an invalid unique index left under the index's name by a failed concurrent build |
| Generated model | `internal/store/generated/models.go` | `AlertEvent.FanoutPayload pqtype.NullRawMessage`. No query file changed, so no other generated file has a content change |

## Key implementation decisions

- **The column comment sits right after the column**, before the constraint statements. The plan lists the six schema statements in order and asks for a `COMMENT ON COLUMN` without placing it. The column stays the file's first statement, which the partial-apply test runs alone.
- **The partial-apply test reads the up file's first statement through golang-migrate's parser** rather than repeating its text, and asserts that statement is the column, so the test follows the file.

## Gotchas discovered

- **`pg_get_indexdef` output includes the schema** (`ON public.alert_events`), so the test matches the index definition by its prefix and its `USING btree (...) WHERE ...` suffix instead of the whole string.

## Quality checks

- **Red run:** all three new tests failed with `open 000071_alert_events_fanout_payload.down.sql: file does not exist`.
- **Break-check:** with the up file's `DROP INDEX CONCURRENTLY` removed, `TestAlertEventsFanoutPayloadMigration_ReplacesInvalidIndex` failed (the invalid unique index on `org_id` survived). Restored from a saved copy.
- **Tests:** `go test ./migrations -count=1` passed (16 tests). `go test ./internal/store -count=1` passed (657 top-level tests).
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
