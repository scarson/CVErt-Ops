# Claim an alert event's fan-out payload with its deliveries

> **Date:** 2026-12-14
> **Commits:** `588f8d99` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 5 Task 5 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Fan-out claims the payload")

## What was built

| Feature | Files | Description |
|---|---|---|
| `ClaimAlertEventPayload :one` | `internal/store/queries/alert_rules.sql`, `internal/store/generated/alert_rules.sql.go` | The plan's SQL, with the predicate columns qualified `alert_events.`. A `FOR UPDATE` CTE selects the event if its payload is not null, its org is not suspended (read without locks) and, with `only_if_open`, it is open; the `UPDATE` sets the payload to null and returns the old payload and `rule_id` |
| `ListFanoutRecipients :many` | `internal/store/queries/alert_rule_channels.sql`, `internal/store/generated/alert_rule_channels.sql.go` | The plan's SQL: the rule's bound, not-deleted channel IDs ordered by ID, joined to the rule, so a deleted, draft or disabled rule returns none |
| `Store.FanOutAlertEvent` | `internal/store/notification_delivery.go` | One `withBypassRawTx`: claim (no row returns `false, nil`), list recipients, `upsertDeliverySQL` per channel in the returned order. An upsert error rolls back the claim. No recipient commits the claim with no delivery. The doc comment gives the claim conditions, the rollback behaviour and the lock order |
| `ListActiveChannelsForFanout` comment | `internal/store/queries/alert_rule_channels.sql` | Now says resolution fan-out uses it and alert fan-out uses `ListFanoutRecipients` |
| Tests | `internal/store/alert_event_fanout_test.go` (new) | The plan's eleven tests. Helpers: `fanoutFixture` (org, active rule, bound webhook channels sorted by ID; `fire`, `fanOut`, `startFanOut`, `resolve`), `alertBatches`/`assertAlertBatch` (exact entries of each pending alert batch), `assertNoDeliveries`, `waitForStatementLockWaiters` (two-waiter poll), `installGate`/`holdGate` (statement-level trigger that waits on an advisory lock) |

## Key implementation decisions

- **Every `FanOutAlertEvent` call in the tests runs through `tdb.AppStore`**, the application role, including the simple ones, so the tests also cover the role's grants on `alert_events` and `notification_deliveries`. Setup, gates, holders and polling use the superuser pool.
- **The two-waiter helper waits on a ticker, not `time.Sleep`**, and checks each completion channel before each wait. It counts `DISTINCT pid` among `wait_event_type = 'Lock'` sessions of the current database whose query text holds the substring, read through `tdb.DB()`.
- **Each `ClaimAndReopen` subtest has its own database clone**, because the gate triggers are per database and the `alert_events` gate would also fire on the other subtests' setup writes. Advisory locks are per database, so one gate key serves every test.
- **The suppressed-reopen case has a control in the same database**: another owed event of the same rule fans out after the gate is released and writes its payload.
- **`WritesEachChannelAndClaims` also checks the debounce window**: `send_after = created_at + 120 s`, both set by `now()` in the claim's transaction, so the comparison uses one clock reading (testing-pitfalls §16, database clock readings).
- **`UpsertFailureRollsBackEveryChannel` uses a per-row `BEFORE INSERT` trigger** that raises for the channel with the larger ID, so the failure comes on the second upsert, after the first wrote a row in the same transaction.

## Gotchas discovered

- None beyond the known ones. The plan's SQL generated as given with sqlc v1.30 (`pqtype.NullRawMessage` for the claimed payload, `[]uuid.UUID` for the recipients). `sqlc generate` again rewrote every generated file with LF endings; only the two files with real changes were kept, restored with one pathspec.

## Quality checks

- **Red run:** the test file failed to compile on `s.AppStore.FanOutAlertEvent undefined`, the only compile error.
- **Green:** `go test ./internal/store -run 'TestFanOutAlertEvent' -count=1 -v` passed, 11 top-level tests and 22 PASS lines with subtests, on the first run.
- **Mutation check:** `FOR UPDATE` removed from `ClaimAlertEventPayload` (query and generated file copied outside the repository, `sqlc generate`). `TestFanOutAlertEvent_ConcurrentClaimsOneWrites` failed: both calls returned true and each channel's batch held `[P, P]`. After restoring the copy and regenerating, the generated file was byte-identical to the saved one and the test passed.
- **Package:** `go test ./internal/store -count=1 -timeout=600s` passed in 72 s (688 top-level tests).
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
