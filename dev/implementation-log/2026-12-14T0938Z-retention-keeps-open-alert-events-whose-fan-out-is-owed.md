# Retention keeps open alert events whose fan-out is owed

> **Date:** 2026-12-14
> **Commits:** `36c9c1c8` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 6 Task 6 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Retention")

## What was built

| Feature | Files | Description |
|---|---|---|
| `CleanupAlertEvents` keeps owed open events | `internal/store/queries/retention.sql`, `internal/store/generated/retention.sql.go` | The candidate CTE also requires `(fanout_payload IS NULL OR NOT last_match_state)`. The query comment says an open event whose fan-out is owed is kept, and that `FOR UPDATE` re-checks this on the newest version. A resolved event is still deleted by age whatever its payload |
| Tests | `internal/store/retention_test.go` | `TestCleanupAlertEvents_KeepsOwedOpenEvent`, `TestCleanupAlertEvents_DeletesResolvedEventWithLeftoverPayload` (characterization), `TestCleanupAlertEvents_KeepsEventWhosePayloadBecomesOwedAfterSnapshot`. Helpers: `retentionFiredAt`/`retentionCutoff` (fixed times), `setAlertEventsFiredAt`, `alertEventExists`, `mustCleanupAlertEvents` |

## Key implementation decisions

- **Events are created only through `RecordAlertEvent`** (the `newFanoutFixture` rule, active and bound to one channel). The control event with no payload is a fire recorded with a nil payload. Fire times are then set to a fixed value (2020-01-01) with a raw `UPDATE`, and the cutoff is fixed (2021-01-01), so no test compares Go's clock with the database's (testing-pitfalls §16, database clock readings).
- **The after-snapshot test uses a cutoff of 2200-01-01.** The reopen sets `last_fired_at` from the database clock, and a fixed far-future cutoff is later than any time it can record, so the reopened event is still expired by age and only its owed payload keeps it. The test asserts this precondition in SQL (`last_fired_at < cutoff` on the stored row) instead of comparing clocks.
- **The gate is the `installGate`/`holdGate` pair from `alert_event_fanout_test.go`**: a statement-level `BEFORE DELETE` trigger on `alert_events` waiting on an advisory lock, the same mechanism as `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot`. The cleanup runs through `startHeldCall` as the application role, and the test waits for it with `WaitForLockWait(..., "CleanupAlertEvents", done)`.
- **The resolved event in the after-snapshot test starts with a null payload**, so the reopen's payload is the only one in play, and the fan-out after the release writes exactly that payload to the channel's batch.
- **Each test that keeps an event also claims its payload** with `FanOutAlertEvent` and checks the channel's batch entries, then shows that a cleanup with the same cutoff deletes it, so the kept event is kept because of its payload and not for another reason.

## Gotchas discovered

- None. `sqlc generate` again rewrote every generated file with LF endings; only `retention.sql.go` had a real change, and the rest were restored with one pathspec.

## Quality checks

- **Red run:** `KeepsOwedOpenEvent` failed (deleted = 2, want 1; owed event deleted). `KeepsEventWhosePayloadBecomesOwedAfterSnapshot` failed (deleted = 1, want 0; reopened event deleted). `DeletesResolvedEventWithLeftoverPayload` passed, as a characterization test should.
- **Green:** `go test ./internal/store -run TestCleanup -count=1 -v` passed, 20 tests, including the existing `TestCleanupAlertEvents_*` tests.
- **Mutation checks:** the query was copied outside the repository, broken, regenerated, tested, copied back and regenerated, and `git diff` confirmed the implementation. With the condition written as `fanout_payload IS NULL`, `DeletesResolvedEventWithLeftoverPayload` failed (deleted = 0, want 1). With `FOR UPDATE SKIP LOCKED` removed from the CTE, `KeepsEventWhosePayloadBecomesOwedAfterSnapshot` failed (deleted = 1, want 0). Both passed after the restore.
- **Packages:** `go test ./internal/store ./internal/retention -count=1 -timeout=600s` passed (store 42 s, 698 top-level tests; retention 10 s).
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
