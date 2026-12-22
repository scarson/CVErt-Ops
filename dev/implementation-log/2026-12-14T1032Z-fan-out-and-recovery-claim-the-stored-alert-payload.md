# Fan-out and recovery claim the stored alert payload

> **Date:** 2026-12-14
> **Commits:** `f49521a8` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 8 Task 8, first part: the green commit with the production change and every adapted test (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Fan-out claims the payload" and "Recovery"). The new tests the task lists follow in later commits.

## What was built

| Feature | Files | Description |
|---|---|---|
| Event-ID fan-out | `internal/alert/evaluator.go`, `internal/notify/dispatcher.go` | `alert.Dispatcher.Fanout(ctx, orgID, eventID)`. `notify.Dispatcher.Fanout` calls `FanOutAlertEvent(..., onlyIfOpen=false, debounce)`; the new `RecoverFanout` passes `true`. `FanoutResolution` is unchanged and is the only user of the private `fanout` helper, `buildSnapshot` and `ListActiveChannelsForFanout` |
| Recovery scan on owed payloads | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` | `OrphanedAlertEvents(cursor_time, cursor_id, bound, row_limit)` returns `(org_id, id, last_fired_at)` of open events with a non-null `fanout_payload`, fired before the bound, in `(last_fired_at, id)` order, skipping suspended orgs. Deliveries and fire-time comparisons are gone from the condition. `AlertRecoveryBound` (sqlc and store method) is the database's `now() - 5 minutes` |
| Single-page recovery pass | `internal/notify/worker.go` | `runRecovery` reads the bound, lists the first page from the zero cursor, and calls `RecoverFanout` per row. `Worker` fields `recoveryPageSize` (`defaultRecoveryPageSize = 100`), `recoveryBound`, `orphanPage`; test setters `SetRecoveryPageSize`, `SetRecoveryBound`, `SetOrphanPage` in `export_test.go` for Task 9 |
| Test fixtures | `internal/alert/evaluator_test.go`, `internal/alert/org_suspension_test.go`, `internal/notify/testhelpers_test.go`, `internal/store/notification_delivery_test.go` | `newMockDispatcher(t, tdb)` (records `eventID`, looks up rule and CVE at call time); `ageAlertEvents` in alert and notify, `agePastRecoveryBound`, `orphanedEvents`, `mustFanOutNow` in store; `mustCreateActiveBoundRule`, `mustRecordFire`, `storedFanoutPayload`, `alertBatchEntries`, `assertBatchEntries` in notify |

## Key implementation decisions

- **The mock dispatcher fails loudly without a lookup.** `Fanout` panics with a message naming `newMockDispatcher` when the lookup is nil; a lookup error is reported with `t.Errorf`. A mock built with `&mockDispatcher{}` therefore cannot silently record nothing.
- **Aged fixtures use one fixed time** (2026-01-01 UTC) for `first_fired_at` and `last_fired_at`, and the store scan uses the database's `now()`, read in its own statement, as the bound. No assertion compares clocks across transactions.
- **`TestFanout_SendsStoredPayload` keeps every field check of the test it replaces, but narrows what they cover.** It ingests the CVE through the merge pipeline and the EPSS adapter (a copy of `internal/alert`'s `applyEPSSScore`, since `internal/testutil` is out of scope), so the stored payload has every field, then changes the CVE through `ingestCVE` and checks the delivered entry holds the fire-time values verbatim. The commit body's "Narrowed: none" is wrong: `TestFanout_BuildSnapshot_FullCVEData` was the only test that sent a fully populated CVE through `Dispatcher.buildSnapshot`, which `FanoutResolution` still uses, and the rewritten test no longer reaches `buildSnapshot`. The follow-up commit adds `TestFanoutResolution_FullCVESnapshot` (`internal/notify/resolution_test.go`), which restores that coverage through resolution fan-out.

## Gotchas discovered

- **`TestEvaluate_EventStoresCandidateSnapshot` was missing from the plan's adaptation list.** It evaluated with the real dispatcher and then read the stored payload; the new `Fanout` claims it (here retiring it, since the rule has no bound channel), so the package run failed with a null payload. It now uses the recording dispatcher, with its payload assertion unchanged and a check that the fire was fanned out once.
- **The EPSS adapter skips IDs that are not CVE-shaped** (`WARN epss: skip row with malformed CVE ID`): `CVE-2025-SNAP01` got no score. The test uses `CVE-2025-90001`, and the helper asserts the score landed.
- **A `timestamptz` parameter minus an interval needs a cast** in raw test SQL (`$1::timestamptz - interval '2 hours'`), or Postgres types the expression as an interval.

## Quality checks

- **Packages:** `go test ./internal/store ./internal/alert ./internal/notify -count=1 -timeout=600s`: store passed (36 s); alert failed on the test above; notify passed. After the fix, `go test ./internal/alert ./internal/notify -count=1 -timeout=600s -v` passed (alert 118 s, notify 8 s; 325 top-level tests and 409 subtests). `TestSend_ErrorHidesURLPath/dial_refused` passed in both runs.
- **Mutation checks** (listed in the commit body): the scan without the suspended-org condition, without `last_match_state`, and without `fanout_payload IS NOT NULL`; the evaluator passing the rule ID as event ID; a 6-second debounce append; and a recovery bound moved 10 years back. Each failed the adapted tests that protect it.
- **go build ./... and go vet ./...:** clean. `cmd/cvert-ops/main.go` compiles unchanged.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
- **Line endings:** `git diff --stat` and `git diff --ignore-cr-at-eol --stat` agree (21 files, 767 insertions, 448 deletions).
