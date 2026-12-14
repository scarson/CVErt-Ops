# Record an alert match in one statement

> **Date:** 2026-12-14
> **Commits:** `89114f2d`, `9aa6fb87` on `claude/atomic-match-recording`
> **Plan:** `dev/plans/2026-12-14-atomic-alert-event-recording.md` (Task 2: one store method records a match)

## What was built

| Feature | Files | Description |
|---|---|---|
| `RecordAlertEvent` query and store method | `internal/store/queries/alert_rules.sql`, `internal/store/generated/alert_rules.sql.go`, `internal/store/alert_rule.go` | Takes the org's feed lock, then one `INSERT ... ON CONFLICT DO UPDATE ... WHERE alert_events.last_match_state = false RETURNING id`. Inserts a new key, reopens a resolved event, leaves an open event alone (no row, mapped to `uuid.Nil`). `InsertAlertEvent` and `ReopenAlertEvent` are removed from the query file, the store and `AlertRuleStore` |
| Evaluator per-event path | `internal/alert/evaluator.go` | `evaluateRule` makes one `RecordAlertEvent` call per match; the `cveExists` check and the `eventID != uuid.Nil` fan-out condition are unchanged. The `cursorRescanWindow` comment describes recording instead of the two calls |
| Tests | `internal/store/alert_rule_test.go` and the other test callers | Two red tests, seven characterization tests through a `recordMatch` helper, and every caller of the old methods moved to `RecordAlertEvent` |

## Key implementation decisions

- **Reopen time is `statement_timestamp()`** — the recording statement's start, after the feed lock is acquired. A new event keeps the column defaults (`now()`), so orphan recovery's comparison of `last_fired_at` with deliveries' `created_at` sees the same values for new events as before.
- **One `nextval` per call** — drawn in `VALUES` even when nothing is written; a reopen takes `EXCLUDED.feed_seq`.
- **`waitForFeedLockWaiters(t, db, org, n)`** in `internal/store/alert_event_feed_test.go` counts distinct waiting PIDs on the org's feed lock, so the one-winner test can release the holder only after at least two callers queue. The three single-waiter callers pass `n = 1`.
- **Existing reopen tests kept their assertions** — `TestRecordAlertEvent_Reopen` (formerly the reopen test) backdates the event before the reopen instead of comparing two clock readings, and its "another material_hash" step now asserts a distinct new event and the original's unchanged state. The feed-lock, app-role, deadlock and feed-reentry tests record twice where they reopened. The activation comparison test's per-event path is one `RecordAlertEvent` call per match.
- **Test doubles** — `pageCountingStore` counts `RecordAlertEvent` calls (`eventRecords`); `eventInsertFailingStore` is `eventRecordFailingStore` and fails `RecordAlertEvent` with `simulated record failure`.

## Gotchas discovered

- **A `BEFORE UPDATE` row trigger fires for `INSERT ... ON CONFLICT DO UPDATE`** when the update branch runs, with `OLD` the existing row. `TestRecordAlertEvent_ReopenTimeIsRecordingStatementStart` relies on this and confirms it: the probe table holds exactly one row after the reopen.
- **`ON CONFLICT DO NOTHING` does not wait on a row lock** — it saw the row that the retention transaction held `FOR UPDATE` and returned at once, which is why the old two-step protocol waited only in the reopen's `UPDATE`, then found the row deleted. The upsert's `DO UPDATE` waits on the retention transaction, then retries the insert.
- **`WaitForLockWait(..., "alert_events", ...)`** matches both the old `UPDATE alert_events` and the upsert's `INSERT INTO alert_events`; for the feed-lock wait the substring `LockAlertEventFeed` (sqlc's name comment) avoids matching the test holder's own lock statement, which is idle rather than waiting anyway.

## Quality checks

- **Red** (`recordMatch` as insert-then-reopen, before `RecordAlertEvent` existed):
  - `TestRecordAlertEvent_RetentionDeletesEventDuringRecord`: `recordMatch returned uuid.Nil: the fire was lost when retention deleted the event`
  - `TestRecordAlertEvent_ReopenTimeIsRecordingStatementStart`: `reopens recorded = [false], want one whose last_fired_at is the recording statement's start`
  - The seven characterization tests passed.
- **Green:** after switching `recordMatch` to `RecordAlertEvent`, all nine `TestRecordAlertEvent_` tests pass. After the caller migration: `go test ./internal/store -count=1` ok (650 tests), `go test ./internal/alert -count=1` ok (116 tests), `go test ./internal/api -count=1` ok (1195 tests).
- **golangci-lint (`./internal/store/... ./internal/alert/... ./internal/api/...`):** 0 issues.
- No `InsertAlertEvent(` or `ReopenAlertEvent(` remains under `internal/`. Full suite not run.
