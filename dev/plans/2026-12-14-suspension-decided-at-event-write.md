# Suspension decided at the event write

Date: 2026-12-14. Branch `claude/suspension-at-event-write` (based on `claude/atomic-match-recording`, scarson/CVErt-Ops#320), PR to `dev`. Revised after codex review round 1.
Second of three PRs Sam ordered on 2026-12-13: atomic alert event recording (#320), this one, then the alert fan-out design (`dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md` on branch `claude/blissful-spence-dd6c1a`). No schema change. After #320 merges, `origin/dev` is merged into this branch (no rebase, no force-push) and the PR opens against `dev`.

## Problem

Org suspension (`dev/plans/2026-12-13-org-suspension-design.md`, scarson/CVErt-Ops#305) records a suspended org's fires with `suppress_delivery = true` and sends no resolution notification for them. The evaluator decides this from `org_suspended`, which `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` read when the rules are loaded (`internal/alert/evaluator.go`: `EvaluateRealtime` passes `rule.OrgSuspended` to `evaluateRule`; the batch and EPSS paths pass it to `evaluateRuleInChunks`). A batch or EPSS run can take a long time between loading the rules and recording a rule's events, and a suspend or unsuspend can commit in between:

1. **Suspended during the run:** the fire is recorded with delivery enabled and fanned out. Its deliveries are held while the org is suspended and sent after unsuspend, so a fire that happened during the suspension is delivered.
2. **Unsuspended during the run:** the fire is recorded with `suppress_delivery = true` and never delivered. The event already exists at that hash, so later evaluations do not fire it again: the alert is lost for good.
3. Resolutions have the same two cases: `evaluateRule` skips the resolution fan-out when the hint says suspended, whatever the org's state when the event is resolved.

## Design

Each statement that records or resolves events reads the org's suspension in its own transaction, after the feed lock, with a share lock on the org row (`GetOrgSuspendedForShare`, `internal/store/queries/org.sql`, already used by `AcceptOrgInvitation` and the digest claim). A suspend or unsuspend is an `UPDATE organizations` (`AdminPatchOrg`, `AdminSuspendOrg`), which waits for the share lock; a writer that reaches the share lock while a suspend or unsuspend is uncommitted waits for it and reads the committed result. So the suspension state that decides a fire or a resolution is the state when its event is written, and it cannot change before that transaction commits.

Lock order in the writers becomes: org feed advisory lock, then the org row `FOR SHARE`, then event rows. The suspend and unsuspend statements lock only the org row and take no feed lock or event row lock, so no wait cycle is added. Other `organizations` updates (tier, name) also wait for an event writer's share lock, which is held for one short transaction.

The hint from rule loading stays, but only to choose which store call to make.

### Single match: `RecordAlertEvent`

`RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash) (eventID uuid.UUID, suppressed bool, err error)`:
- The `suppressDelivery` parameter is removed. In its transaction, after the feed lock, the method reads the org's suspension with `GetOrgSuspendedForShare` and records the fire with `suppress_delivery` set to it (the upsert's `$5`).
- It returns the event ID as before (an ID only for an insert or a reopen) and whether that fire was suppressed.
- The evaluator fans out only when `eventID != uuid.Nil && !suppressed`. This guard lands in the same commit as the signature change, so no commit fans out a fire recorded as suppressed.

No production caller passes `suppressDelivery = true` today (the evaluator passes `false`; activation and suspended orgs use the page method), so removing the parameter loses nothing.

### Pages: activation and suspended orgs

`RecordActivationAlertEvents` keeps recording activation pages with delivery suppressed, whatever the org's state: an activation scan never sends.

A suspended org's page gets its own method, `RecordSuspendedOrgAlertEvents(ctx, orgID, ruleID, matches) (written int64, orgSuspended bool, err error)`. After the feed lock it reads the org's suspension with `GetOrgSuspendedForShare`:
- suspended: it runs the same page upsert (the `RecordActivationAlertEvents` SQL query, `suppress_delivery = true`) and returns the count with `orgSuspended = true`;
- not suspended: it writes nothing and returns `orgSuspended = false`. The evaluator then records the page's matches one by one, exactly as for an org that was never suspended: the `cveExists` check, then `RecordAlertEvent`, which decides each fire under its own share lock (so a suspension committed between two of these writes suppresses the later ones) and fans out the unsuppressed ones.

Both methods share one store helper; the SQL is unchanged. `evaluateRule` returns `len(matched)` as its match count in every path, as now; the page writer's `written` count (events inserted or reopened) is not the run's match count.

### Resolution: `ResolveAlertEvent`

`ResolveAlertEvent` reads the org's suspension the same way, in its transaction after the feed lock, and reports a resolution as deliverable only when it changed a row recorded with delivery enabled and the org is not suspended. `evaluateRule` fans out a resolution whenever `ResolveAlertEvent` says so; it no longer also checks the hint. Activation does not run resolution detection (`suppressResolution`), as now.

A `ResolveAlertEvent` error (a database failure, now including the share-lock read) is returned from `evaluateRule` as an evaluation error, with the match and candidate counts it has, instead of being logged and skipped. The batch and EPSS paths then hold their cursor and evaluate the CVE again (PLAN.md §10.3, cursor advancement: a rule whose evaluation fails holds the cursor). A failed resolution fan-out (after the resolve committed) is still logged and skipped, as now.

### `evaluateRule`

`evaluateRule`'s `suppressDelivery` parameter becomes two meanings that are currently one flag:
- `activation`: record pages with `RecordActivationAlertEvents` and skip resolution detection (with `suppressResolution`, as now);
- `orgSuspendedHint`: try `RecordSuspendedOrgAlertEvents` first, and fall back to per-match recording when the org is no longer suspended.

The implementer chooses the parameter shape (two bools or a small mode type) to keep call sites readable; `evaluateRuleInChunks` and the three live paths pass the hint, `EvaluateActivation` passes activation.

### What this PR does and does not guarantee

It guarantees that whether a fire or a resolution is delivered follows the org's suspension when its event is written. Two gaps about the content of a delivery remain and are closed by the fan-out PR, not here; both exist on `dev` today:
- **Live fan-out reads the CVE's current row.** `Dispatcher.Fanout` (`internal/notify/dispatcher.go`) builds the payload from the CVE row after the event commits. If the CVE changes in between (for example to a version then recorded suppressed during a suspension), a held delivery carries the newer content. The fan-out design stores each fire's payload, read in the matching statement.
- **Orphan recovery orders fires by `last_fired_at`.** `OrphanedAlertEvents` skips an event superseded by a newer fire by comparing `last_fired_at`, but a new event takes `now()` (its transaction's start) and a reopen takes `statement_timestamp()`, so two concurrent writers can record a later fire with an earlier time. Recovery can then pick the older event and build its payload from the current row, the newer, suppressed version. Codex reproduced this on PostgreSQL 18 with the #320 SQL. The fan-out design replaces the timestamp comparison with supersession by the CVE's current material hash in the writing statement, and the stored payload; its tests include this interleaving.

## Docs

- `PLAN.md` §17 site admin API (the orgs bullet, "its rules are still evaluated but every fire is recorded with delivery suppressed"): the suspension that decides a fire or resolution is read when its event is written, under a share lock on the org row.
- `PLAN.md` §10.4 (the event paragraphs: resolution notifications, silent activation reopens, the page upsert used for "a suspended org's matches"): a suspended org's page is written only while the org is still suspended at the write; otherwise its matches are recorded one by one.
- `internal/store/queries/alert_rules.sql`, the comments on `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` ("org_suspended tells the evaluator to record a suspended org's fires with delivery suppressed"): `org_suspended` chooses the page path; the writing transaction decides suppression. Regenerate sqlc.
- `CLAUDE.md` and `AGENTS.md`, "Alert evaluation", the `alert_events` bullet: `RecordActivationAlertEvents` records activation pages; `RecordSuspendedOrgAlertEvents` records a suspended org's page with the same SQL, only while the org is suspended at the write.
- `dev/implementation-pitfalls.md`: a short NOTIFY entry on deciding per-event state from a value read at the start of a long batch; the fix is to read it in the writing transaction under a lock the state change must wait for. Checklist line.
- `dev/implementation-log/`: an entry after each implementation commit.

## Tasks

TDD throughout. Interleavings are forced with locks and `TestDB.WaitForLockWait` (`internal/testutil/lockwait.go`), or with a test double that wraps the real store and changes the org's suspension at a chosen call; never with sleeps or goroutine start order. Every blocking step has a bounded context and a cleanup that releases the holder before joining goroutines. CVE test data through `ingestPatch` or `SeedCorpus`, never raw inserts. `sqlc generate` with the CRLF restore step when a `.sql` file changes. `golangci-lint run --allow-parallel-runners` on changed packages. Commit, then an implementation-log entry.

### Task 1: Decide suspension at the write (store and evaluator)

Files: `internal/store/alert_rule.go` (`RecordAlertEvent`, `ResolveAlertEvent`, `RecordActivationAlertEvents`, new `RecordSuspendedOrgAlertEvents`, `AlertRuleStore`), `internal/alert/evaluator.go` (`evaluateRule`, `evaluateRuleInChunks`, `EvaluateRealtime`, `EvaluateActivation`, comments), tests in `internal/store` and `internal/alert`, and every caller and test double of the changed signatures (search `RecordAlertEvent(`, `ResolveAlertEvent(` and `AlertRuleStore`).

**Step 1, red on the untouched branch.** Write these and run them before any production change; record each failure:
- In `internal/alert/org_suspension_test.go`, a test double of `AlertRuleStore` wraps the real store and suspends or unsuspends the org right after `ListActiveRulesForEvaluation` (or `ListActiveRulesForEPSS`) returns, so the hint is stale. Build the evaluator with `alert.New` over the double and a real dispatcher. Cases:
  - suspended after rule load, realtime path: the fire is recorded suppressed and nothing is fanned out (today it fans out);
  - unsuspended after rule load, realtime path: the fire is recorded with delivery enabled and fanned out (today it is suppressed);
  - the same two for the batch path, and the unsuspended case for the EPSS path;
  - resolution with the hint stale in each direction: a resolution is fanned out exactly when the org is not suspended at the resolve (today it follows the hint).
- In `internal/store`, through a test helper that calls today's `RecordAlertEvent` with `suppressDelivery = false` and today's `ResolveAlertEvent`: on a suspended org, the fire is recorded suppressed (today it is not), and the resolve of an unsuppressed open event reports no resolution (today it reports one).

**Step 2, implement** the store and evaluator changes together, then switch the helpers to the new signatures and run everything. Tests that pass after the store change alone are characterization for the evaluator.

**Step 3, tests of the new behaviour** (written against the new signatures; `RecordSuspendedOrgAlertEvents` is new, so its tests are red by compilation only, and its behaviour is red through the evaluator tests above):
- `RecordSuspendedOrgAlertEvents`: suspended org → writes the page suppressed and returns its count with `orgSuspended = true`; active org → writes nothing (no event, no feed position change) and returns `orgSuspended = false`.
- **A suspend waits for a recording transaction.** (1) A separate transaction with RLS bypass locks an existing resolved event row (`SELECT … FOR UPDATE`). (2) Start `RecordAlertEvent` for that key with a bounded context; wait with `WaitForLockWait` until its `alert_events` statement waits (it holds the feed lock and the org share lock). (3) Start `AdminPatchOrg` (suspend) with a bounded context; wait until `UPDATE organizations SET suspended_at` waits on a lock. (4) Release the event row. Collect both results independently (not by completion order) and check the persisted state: the fire is recorded with `suppress_delivery = false` and the call reported `suppressed = false`; the org is suspended.
- **A writer waits for an uncommitted suspend.** (1) A transaction runs the suspend `UPDATE` and stays open. (2) Start `RecordAlertEvent`; wait until it waits on the org row (`GetOrgSuspendedForShare`). (3) Commit the suspend. The fire is recorded suppressed. The same with an uncommitted unsuspend: the fire is recorded with delivery enabled.
- **Fallback page.** In `internal/alert`, the stale hint says suspended and the org is active, for a page with an already-open event, a resolved event and a new event (CVEs ingested with `ingestPatch`): the page method writes nothing; the resolved and new matches fire once each and are fanned out; the open event is unchanged; the run row's `matches_found` and `AlertMatchesTotal` increase by the number of matched candidates (3); resolution detection still runs after the fallback, including for a rule whose page has no matches. A suspension committed between two fallback writes (the test double suspends the org after the first `RecordAlertEvent` returns) suppresses the later fires.
- **Resolve errors hold the cursor.** A test double makes `ResolveAlertEvent` fail once on the batch path: the run row records an error, the cursor is held, and the next run resolves the event (the shape of `TestEvaluateBatch_RuleErrorDoesNotSkipCVEs`).

**Existing tests (characterization).** Each test that passed `suppressDelivery = true` or relied on the hint keeps what it asserts. Where it needs a suppressed fire, it suspends the org for that write and unsuspends it before any assertion or fixture that expects an active org (for example the suppressed-then-unsuppressed reopen in `internal/store/alert_rule_test.go` around lines 203–242, and the mixed-hash resolution around 745–792). Activation-baseline cases (for example `internal/store/alert_event_activation_test.go` around 139–155) seed through `RecordActivationAlertEvents` with an ingested CVE and resolve while the org is active, so a pass cannot come from a still-suspended org. `TestSuspendedOrg_*` and the activation tests pass unchanged in what they assert.

### Task 2: Docs

As in the Docs section.

## Verification

- Task 1: `./internal/store`, `./internal/alert`, `./internal/api`.
- Before the PR: merge `origin/dev`, then `go test ./... -count=1 -timeout=600s` with `web/dist` present, and `golangci-lint run --allow-parallel-runners`.
