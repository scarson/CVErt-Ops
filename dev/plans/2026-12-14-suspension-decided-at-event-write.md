# Suspension decided at the event write

Date: 2026-12-14. Branch `claude/suspension-at-event-write` (based on `claude/atomic-match-recording`, scarson/CVErt-Ops#320; rebased onto `dev` once that merges), PR to `dev`.
Second of three PRs Sam ordered on 2026-12-13: atomic alert event recording (#320), this one, then the alert fan-out design (`dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md` on branch `claude/blissful-spence-dd6c1a`). No schema change.

## Problem

Org suspension (`dev/plans/2026-12-13-org-suspension-design.md`, scarson/CVErt-Ops#305) records a suspended org's fires with `suppress_delivery = true` and sends no resolution notification for them. The evaluator decides this from `org_suspended`, which `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` read when the rules are loaded (`internal/alert/evaluator.go`: `EvaluateRealtime` passes `rule.OrgSuspended` to `evaluateRule`; the batch and EPSS paths pass it to `evaluateRuleInChunks`). A batch or EPSS run can take a long time between loading the rules and recording a rule's events, and a suspend or unsuspend can commit in between:

1. **Suspended during the run:** the fire is recorded with delivery enabled and fanned out. Its deliveries are held while the org is suspended and sent after unsuspend, so a fire that happened during the suspension is delivered.
2. **Unsuspended during the run:** the fire is recorded with `suppress_delivery = true` and never delivered. The event already exists at that hash, so later evaluations do not fire it again: the alert is lost for good.
3. Resolutions have the same two cases: `evaluateRule` skips the resolution fan-out when the hint says suspended, whatever the org's state when the event is resolved.

## Design

Each statement that records or resolves events reads the org's suspension in its own transaction, after the feed lock, with a share lock on the org row (`GetOrgSuspendedForShare`, `internal/store/queries/org.sql`, already used by `AcceptOrgInvitation` and the digest claim). A suspend or unsuspend is an `UPDATE organizations` (`AdminPatchOrg`, `AdminSuspendOrg`), which waits for the share lock. So the suspension state that decides a fire is the state at the moment its event is written, and it cannot change before that transaction commits.

Lock order in the writers becomes: org feed advisory lock, then the org row `FOR SHARE`, then event rows. The suspend and unsuspend statements lock only the org row and take no feed lock or event row lock, so no wait cycle is added. Other `organizations` updates (tier, name) also wait for an event writer's share lock, which is held for one short transaction.

The hint from rule loading stays, but only to choose which store call to make.

### Single match: `RecordAlertEvent`

`RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash) (eventID uuid.UUID, suppressed bool, err error)`:
- The `suppressDelivery` parameter is removed. In its transaction, after the feed lock, the method reads the org's suspension with `GetOrgSuspendedForShare` and records the fire with `suppress_delivery` set to it (the upsert's `$5`).
- It returns the event ID as before (an ID only for an insert or a reopen) and whether that fire was suppressed.
- The evaluator fans out only when `eventID != uuid.Nil && !suppressed`.

No production caller passes `suppressDelivery = true` today (the evaluator passes `false`; activation and suspended orgs use the page method), so removing the parameter loses nothing.

### Pages: activation and suspended orgs

`RecordActivationAlertEvents` keeps recording activation pages with delivery suppressed, whatever the org's state: an activation scan never sends.

A suspended org's page gets its own method, `RecordSuspendedOrgAlertEvents(ctx, orgID, ruleID, matches) (written int64, orgSuspended bool, err error)`. After the feed lock it reads the org's suspension with `GetOrgSuspendedForShare`:
- suspended: it runs the same page upsert (`RecordActivationAlertEvents` query, `suppress_delivery = true`) and returns the count with `orgSuspended = true`;
- not suspended: it writes nothing and returns `orgSuspended = false`. The evaluator then records the page's matches one by one with `RecordAlertEvent`, which decides each fire and fans out the unsuppressed ones.

Both methods share one store helper; the SQL is unchanged.

### Resolution: `ResolveAlertEvent`

`ResolveAlertEvent` reads the org's suspension the same way, in its transaction after the feed lock, and reports a resolution as deliverable only when it changed a row recorded with delivery enabled and the org is not suspended. `evaluateRule` fans out a resolution whenever `ResolveAlertEvent` says so; it no longer also checks the hint. Activation does not run resolution detection (`suppressResolution`), as now.

### `evaluateRule`

`evaluateRule`'s `suppressDelivery` parameter becomes two meanings that are currently one flag:
- `activation`: record pages with `RecordActivationAlertEvents` and skip resolution detection (with `suppressResolution`, as now);
- `orgSuspendedHint`: try `RecordSuspendedOrgAlertEvents` first, and fall back to `RecordAlertEvent` per match when the org is no longer suspended.

The implementer chooses the parameter shape (two bools or a small mode type) to keep call sites readable; `evaluateRuleInChunks` and the three live paths pass the hint, `EvaluateActivation` passes activation.

### After the write

A fire recorded while the org was not suspended is owed; if a suspension commits after its transaction and before the fan-out, its deliveries are held and sent after unsuspend, as #305 specifies for deliveries queued before a suspension. A fire recorded while suspended is never delivered.

## Docs

- `PLAN.md`: the org-suspension paragraph on alert evaluation (search `suppress`/`suspended` near the alert evaluation and §11 delivery text): the suspension state that decides a fire is read when its event is written, under a share lock on the org row.
- `dev/plans/2026-12-13-org-suspension-design.md`: none (a design record).
- `dev/implementation-pitfalls.md`: a short entry (NOTIFY section) on deciding per-event state from a value read at the start of a long batch; the fix is to read it in the writing transaction under a lock the state change must wait for. Checklist line.
- `dev/implementation-log/`: an entry after each implementation commit.

## Tasks

TDD throughout: red tests run and seen failing for the stated reason before the change; characterization tests pass before and after. Interleavings forced with locks and `TestDB.WaitForLockWait`, or with a test double that wraps the real store and changes the org's suspension at a chosen call; never with sleeps. CVE test data through `ingestPatch` or `SeedCorpus`, never raw inserts. `sqlc generate` with the CRLF restore step if any `.sql` changes. `golangci-lint run --allow-parallel-runners` on changed packages. Commit per task, then an implementation-log entry.

### Task 1: Store methods read suspension at the write

Files: `internal/store/alert_rule.go` (`RecordAlertEvent`, `ResolveAlertEvent`, `RecordActivationAlertEvents`, new `RecordSuspendedOrgAlertEvents`, `AlertRuleStore`), store tests (`internal/store/alert_rule_test.go`, `alert_event_activation_test.go`), and every caller and test double of the changed signatures (search `RecordAlertEvent(` and `AlertRuleStore`). `internal/alert/evaluator.go` changes only as far as needed to compile (pass the result through; the behaviour change is Task 2).

Red first:
- `RecordAlertEvent` on a suspended org records the fire with `suppress_delivery = true` and reports `suppressed`; on an active org, `false`. (Red on the current code through a test helper that calls today's method with `suppressDelivery = false`: the row is not suppressed.)
- A suspend waits for a recording transaction: an existing resolved event's row is held by a test transaction (`SELECT … FOR UPDATE`); `RecordAlertEvent` runs in a goroutine and blocks on it after taking the org share lock; `AdminPatchOrg` (suspend) runs in a second goroutine; wait until the suspend's `UPDATE organizations` waits on a lock (`WaitForLockWait`); release the row; the record returns `suppressed = false`, then the suspend completes and the org is suspended. (Red on the current code: the suspend does not wait, and nothing decides suppression at the write.)
- `ResolveAlertEvent` on a suspended org with an unsuppressed open event resolves it and reports `false`; on an active org, `true`. (Red: today it reports `true` while suspended.)
- `RecordSuspendedOrgAlertEvents`: org suspended → writes the page suppressed and returns its count with `orgSuspended = true`; org active → writes nothing and returns `orgSuspended = false`.

Characterization: the existing `RecordAlertEvent`, activation-page and resolve tests keep what they assert (tests that passed `suppressDelivery = true` suspend the org instead).

### Task 2: The evaluator follows the store's decision

Files: `internal/alert/evaluator.go` (`evaluateRule`, `evaluateRuleInChunks`, `EvaluateRealtime`, `EvaluateActivation`, comments), `internal/alert/org_suspension_test.go`, other evaluator tests whose call shapes change.

Red first, in `internal/alert/org_suspension_test.go`, with a test double of `AlertRuleStore` that wraps the real store and suspends or unsuspends the org right after `ListActiveRulesForEvaluation` (or `ListActiveRulesForEPSS`) returns, so the hint is stale:
- Suspended after rule load, realtime path: the fire is recorded suppressed and nothing is fanned out. (Red: today it fans out.)
- Unsuspended after rule load, realtime path: the fire is recorded with delivery enabled and fanned out. (Red: today it is suppressed.)
- The same two for the batch path, and the unsuspended case for the EPSS path.
- Resolution: with the hint stale in each direction, a resolution is fanned out exactly when the org is not suspended at the resolve.

Characterization: `TestSuspendedOrg_*` and the activation tests pass unchanged in what they assert.

### Task 3: Docs

As in the Docs section.

## Verification

- Task 1: `./internal/store`, then `./internal/alert` and `./internal/api` (signature changes reach their tests).
- Task 2: `./internal/alert`.
- Before the PR: merge `origin/dev`, then `go test ./... -count=1 -timeout=600s` with `web/dist` present, and `golangci-lint run --allow-parallel-runners`.
