# Store and alert tests for the stored alert payload fan-out

> **Date:** 2026-12-14
> **Commits:** `a18a444f` (store), `4fe93de2` (alert) on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 8 Task 8, the new tests in `internal/store` and `internal/alert` (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Recovery", "Resolution leaves the payload", "Rename" and "Tests"). The new `internal/notify` tests follow separately.

## What was built

| Test | File | What it checks |
|---|---|---|
| `TestAlertRecoveryBound` | `internal/store/notification_delivery_test.go` | the `AlertRecoveryBound` query equals `now()` minus five minutes, both read in one transaction; the store method returns a non-zero time |
| `TestOrphanedAlertEvents_ScanExclusions` | same | one database: the control and an owed event on a rule with a later delivery (case 4) are returned; events at and after the bound, a resolved event with a leftover payload, a suspended org's event, a fanned-out event whose delivery retention deleted (case 2) and one appended to a batch created ten minutes before its fire (case 1) are not |
| `TestOrphanedAlertEvents_PagesWithEqualTimestamps` | same | three events with one `last_fired_at`; limit 2, then the cursor at the second row returns exactly the third, in ID order |
| `TestOrphanedAlertEvents_LateAppendBoundary` | same | the six steps of the plan, from fixed timestamps, with the two boundary comparisons asserted in SQL on the stored values, plus an owed control |
| `TestEvaluate_FanoutSendsStoredSnapshot` | `internal/alert/fanout_payload_test.go` | a CVE changed while the fan-out is held is delivered with the fire-time payload, which is then claimed |
| `TestEvaluate_StaleResolveDoesNotLoseFire` | same | the design's stale resolve, every step held by a hold point; B's alert is delivered with the score B fired with |
| `TestLateBinding_RenameDeliveries_SameHashResolvedCanonical` | `internal/alert/late_binding_test.go` | three subtests on the same-hash collision with a resolved canonical event: matching while active delivers the reopening payload and claims it; not matching and suspended send nothing, also after unsuspend and a recovery pass |
| `TestLateBinding_RenameDeliveries_ResolvedSourceLeftover` | same | `Fanout` for the renamed source event writes nothing; the canonical event's `Fanout` (control) sends its owed payload |

Shared helpers: `setFireTimes`, `orphanedBefore`, `orphanPage`, `ruleAlertDeliveries`, `mustOneAlertDelivery`, `setDeliveryCreatedAt` (store); `holdPoint`, `startCall`, `waitReached`, `pausingDispatcher`, `ruleAlertBatches`, `assertOneAlertBatch`, `assertNoRuleDeliveries` (alert). `createWebhookChannel` was taken out of `newResolutionFixture`, and `runRecoveryPass` out of `TestStaleSuspensionHint_SuspendedDuringFallback`, so the rename tests can bind a channel to a rename fixture's rule and run recovery.

## Key implementation decisions

- **Scan tests pass a fixed bound** (an hour after the aged fire time) instead of a bound read from `now()`, so the event fired after the bound and the one at the bound are excluded without comparing clocks across transactions. Related delivery `created_at` values are set to fixed offsets from the fire time.
- **Case 2 uses retention:** the delivery succeeds and `CleanupNotificationDeliveries` deletes it, rather than a raw `DELETE`.
- **Held goroutines are cleaned up by the test:** `startCall` registers a cleanup that releases its hold points and waits for the call, so a failed assertion cannot leave a goroutine writing after the database handles close.
- **The rename "matching, org active" subtest reads the payload inside the paused `Fanout`,** in the test goroutine (the batch evaluation calls the dispatcher synchronously), so no goroutine calls `t.Fatal`.
- **Controls added where the plan's construction would otherwise pass vacuously:** the scan tests, the suspended rename subtest's recovery pass (an owed event of another rule in the org, recorded through `RecordAlertEvent`), and the resolved-source fan-out.

## Gotchas discovered

- **Red runs need an adapted test double, not only the old code.** On the pre-8a export (`f9cee73d`) the scan is `OrphanedAlertEvents(ctx, limit)` returning `(org_id, rule_id, cve_id)` and `Fanout` takes `(ruleID, cveID)`. The scratch copies of the tests used adapters: `orphanPage` ignored the cursor and bound and mapped rows to event IDs, and the dispatcher double looked up the event ID by rule and CVE. `TestAlertRecoveryBound` does not compile there.

## Quality checks

- **Red and verify-first runs** (scratch export of `f9cee73d`): every test red for its stated reason, the two rename characterization subtests green. Detail in the two commit bodies.
- **Mutation check** (scratch export of HEAD): `Fanout` passing `onlyIfOpen=true` fails `TestEvaluate_StaleResolveDoesNotLoseFire`.
- **Packages:** `go test ./internal/store ./internal/alert -count=1 -timeout=600s` passed (store 57 s, alert 156 s; 702 and 129 top-level tests).
- **go vet ./...:** clean. **golangci-lint run --allow-parallel-runners:** 0 issues.
- **Line endings:** `git diff --stat` and `git diff --ignore-cr-at-eol --stat` agreed for both commits.
