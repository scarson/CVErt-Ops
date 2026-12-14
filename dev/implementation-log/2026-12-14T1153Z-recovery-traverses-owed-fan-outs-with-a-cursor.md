# Recovery traverses owed fan-outs with a cursor

> **Date:** 2026-12-14
> **Commits:** `56a51842` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 9 Task 9 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Recovery", the traversal paragraph, and the traversal item under "Tests").

## What was built

`Worker.runRecovery` (`internal/notify/worker.go`) runs one pass of a traversal kept on the worker in `recovery recoveryTraversal` (active, bound, cursor time, cursor ID):

- with no traversal active, it reads the bound through `recoveryBound` and starts one from the zero cursor; a failed bound read is logged and leaves the traversal inactive;
- it reads one page after the cursor through `orphanPage`; a failed page read is logged and keeps the bound and cursor;
- it calls `RecoverFanout` for each row, logging each failure with `org_id` and `event_id`, and moves the cursor to the last row whatever its fan-out returned;
- a page with fewer rows than the page size ends the traversal.

Only the goroutine running recovery passes (the `Start` loop's recovery ticker, or `RunRecoveryOnce` in tests) touches the state, so it has no mutex; the field's comment says so.

`internal/notify/export_test.go` gains `RecoveryTraversal(w)`, which returns a copy of the state as `RecoveryTraversalState`.

| Test (`internal/notify/recovery_test.go`) | What it checks |
|---|---|
| `TestRecovery_ContinuesPastFailingPage` | page size 2; F1 and F2 fail on one channel and fill pass 1; pass 2 sends E3 and logs nothing |
| `TestRecovery_ShortPageRestarts` | page size 2; pass 1 logs E1's failure and sends E2; pass 2 sends E3 (short page, traversal ends); with the trigger dropped, pass 3 sends E1 |
| `TestRecovery_UnsuspendedOrgBehindCursorRecoveredNextTraversal` | page size 1; E1's org is suspended for pass 1, which sends E2; after unsuspend pass 2 sends E3, pass 3 nothing, pass 4 E1 |
| `TestRecovery_KeepsBoundForWholeTraversal` | first bound one hour before the anchor, the store's after; passes 1 to 3 send O1, O2, nothing; pass 4 sends N1; the recording page wrapper shows the first bound for passes 1 to 3 and the store's bound for pass 4 |
| `TestRecovery_BoundReadErrorLeavesTraversalInactive` (characterization) | a failed first bound read is logged, no page is read, nothing is sent, the traversal stays inactive; pass 2 sends the event |
| `TestRecovery_PageReadErrorKeepsCursor` | page size 2; the second page read fails; pass 2 logs it and leaves the state as after pass 1; pass 3 sends E3 without retrying F1 |

Helpers in `recovery_test.go`: `owedFire`, `newBoundRule`, `recordOwedFire`, `databaseNow`, `refuseDeliveriesTo` (a row trigger raising for one channel ID), `runRecoveryPass` (one pass with a fresh `CaptureLog`), `fanoutFailureLogged`, `assertRecovered`, `assertStillOwed`, `assertTraversalAt`, `assertTraversalInactive`, `pageCall`/`recordPages`.

## Key implementation decisions

- **Fire times from one anchor.** Each test reads the database's `now()` once and sets each event's `first_fired_at` and `last_fired_at` to a distinct offset from it, one minute apart in the order listed, all past the store's bound except N1 to N3, which sit between the two bounds on purpose. The cursor assertions compare the traversal's cursor time with the value the test set, so no two clock readings are compared.
- **One rule and channel per delivered event.** Each delivered event has its own rule, so "pass N sends E" is an exact assertion on that channel's batch entries; only F1 and F2 in the failing-page test share the refused channel, as the plan places them.
- **The page wrapper records every call before delegating**, and the bound test asserts four calls for four passes. The bound source records each store bound it returns, so pass 4's bound is compared for equality with the value the store returned, not with a clock reading.
- **Bound assertions were written with the behavioural ones in step 1**, since they use Task 8's seams; only the traversal-state assertions waited for step 3.

## Gotchas discovered

- None in the environment. The traversal fits the existing seams with no change to the store or the scan query.

## Quality checks

- **Red runs on Task 8's code**, behavioural assertions only: ContinuesPastFailingPage (pass 2 logged F1's and F2's failures and did not send E3), ShortPageRestarts (pass 2 logged E1's failure again), UnsuspendedOrgBehindCursor (pass 2 sent E1, not E3), KeepsBoundForWholeTraversal (pass 3 sent N1; passes 2 and 3 used the store's bound), PageReadErrorKeepsCursor (pass 3 logged F1's failure again). BoundReadErrorLeavesTraversalInactive passed.
- **Verify-first on the bound assertions:** the wrapper recorded all four page calls under the mutation, and the bound-reread mutation fails the test.
- **Mutation checks** (worker.go copied out, broken, restored, `git diff` confirmed): reading the bound on every pass fails KeepsBoundForWholeTraversal (pass 3 sends N1, passes 2 and 3 read with the store's bound, the store's bound read three times); marking the traversal active before reading the bound fails BoundReadErrorLeavesTraversalInactive (active after pass 1, pass 2 lists with a zero bound and sends nothing).
- **Package:** `go test ./internal/notify -count=1 -timeout=600s` passed (214 top-level tests).
- **go vet ./...:** clean. **golangci-lint run --allow-parallel-runners:** 0 issues.
- **Line endings:** `git diff --stat` and `git diff --ignore-cr-at-eol --stat` agreed.
