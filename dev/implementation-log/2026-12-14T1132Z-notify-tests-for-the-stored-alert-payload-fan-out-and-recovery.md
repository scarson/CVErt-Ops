# Notify tests for the stored alert payload fan-out and recovery

> **Date:** 2026-12-14
> **Commits:** `6642dc7c` (dispatcher tests, helpers, snapshot test), `955102a1` (recovery tests) on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 8 Task 8, the new tests in `internal/notify` (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Guarantee", "Recovery", "Which payloads a fire supersedes" and "Tests").

## What was built

| Test | File | What it checks |
|---|---|---|
| `TestRecoverFanout_ResolvedAfterScanWritesNothing` | `internal/notify/dispatcher_test.go` | the scan returns an owed open event; after it resolves, `RecoverFanout` writes nothing and leaves the payload; `Fanout` then writes the leftover payload and claims it |
| `TestFanout_UpsertFailureReturnsErrorAndKeepsPayload` | same | a row trigger refuses the delivery insert for the second of two channels: `Fanout` returns the refusal, no delivery is left, the payload is unchanged; with the trigger dropped both channels get it |
| `TestFanoutResolution_FullCVESnapshot` (strengthened) | `internal/notify/resolution_test.go` | exploit true and KEV false, so a swap of the two flags in `buildSnapshot` fails |
| `TestRecovery_LostFanoutRecoveredOnceWithFiredPayload` | `internal/notify/recovery_test.go` | after a CVSS change, one pass sends the fire-time score; a second pass writes nothing |
| `TestRecovery_LateAppendLeavesOneEntry` | same | an event appended to an open batch created ten minutes before its fire: two passes leave one entry for its CVE |
| `TestRecovery_EPSSOnlyRuleAfterNonEPSSChange` | same | an EPSS-only rule's lost fire after a severity change with the EPSS score unchanged is sent with the fire-time severity and score |
| `TestRecovery_SuspendResolveUnsuspend` | same | the plan's five steps: fan-out while suspended writes nothing, resolve while suspended, then the scan, a pass and retention leave only the control |
| `TestRecovery_SupersededWithInvertedTransactionOrder` | same | the plan's five gate steps; B is suppressed and retires P_A; with A's and B's fire times tied, a pass sends only the control |

Shared helpers in `internal/notify/testhelpers_test.go`: `mustCreateAlertRuleWhere`, `mustActivateAndBind`, `mustSnapshotPayload`, `mustCurrentHash`, `setFireTimes`, `orphanedEvents`, `assertPayloadEqual`, `alertEventFlags`, `ruleDeliveryCount`, `installTrigger`. In `recovery_test.go`, for Task 9's tests: `newRecoveryWorker` (worker with a real dispatcher and captured log), `assertNoErrorLogged`, `mustOneDelivery`, `setDeliveryCreatedAt`, `snapshotField`, `callResult`/`startHeldCall`, `mustBegin`/`mustExec`/`mustCommit`, `installGate`/`holdGate`.

## Key implementation decisions

- **A feed-lock holder queued between A and B in the inverted-order test.** After step 5, A's commit wakes both B (on the feed lock) and the suspension (on the org row). B's `FOR SHARE` can lock the org row before the waiting `UPDATE` takes it, since a share locker that finds the row unlocked does not queue behind a waiting updater, and B would then read the org as active. A test transaction waits on the feed lock ahead of B (the lock queue grants in order), takes it when A commits, and is committed only after the suspension has returned. The five steps are unchanged; the holder makes "the suspension commits, then B reads the org" forced. While it holds the lock, the test also asserts that A's reopen stored P_A.
- **P_A differs from the event's leftover payload.** The seed fire's payload is left over on the resolved event. An EPSS score is applied before P_A is built, which changes the snapshot and keeps `material_hash`, so the check that A stored P_A cannot pass on the leftover value.
- **The gate is an `AFTER UPDATE` statement trigger on `alert_events`,** which fires at the end of A's recording statement (its `ON CONFLICT DO UPDATE` and its `retired` CTE). A waiting there shows in `pg_stat_activity` under the `RecordAlertEvent` statement text, distinct from B's `LockAlertEventFeed`.
- **Retention in the suspend test keeps the control.** The control fired two hours after the resolved event, and the cutoff lies between them, so `CleanupAlertEvents` deletes exactly one event and the remaining one is the control.

## Gotchas discovered

- **Red runs need the helpers too.** The pre-8a test files have no `mustCreateActiveBoundRule`, `mustRecordFire`, `assertBatchEntries` or `applyEPSSScore`. The red export used the current `testhelpers_test.go`, which calls only APIs that exist there, plus a copy of `applyEPSSScore`, with `Fanout(org, rule, cve)` and an `OrphanedAlertEvents(limit)` adapter that maps rows to open event IDs.

## Quality checks

- **Red runs** (scratch export of `f9cee73d`): all seven new tests red for their stated reasons; in the inverted-order test only the recovery assertion failed, so the premise (B suppressed, P_A retired) held there too. Detail in the commit bodies.
- **Mutation checks** (scratch export of HEAD): `RecoverFanout` with `onlyIfOpen=false`; the scan without `AND ae.last_match_state` (fails only the scan assertion); `buildSnapshot` with the flags swapped; `RecordAlertEvent`'s `retired` CTE matching nothing. Each fails its test.
- **Stability:** the inverted-order, suspend and upsert-failure tests passed 10 of 10 with `-count=10`.
- **Package:** `go test ./internal/notify -count=1 -timeout=600s` passed (208 top-level tests).
- **go vet ./...:** clean. **golangci-lint run --allow-parallel-runners:** 0 issues.
- **Line endings:** `git diff --stat` and `git diff --ignore-cr-at-eol --stat` agreed.
