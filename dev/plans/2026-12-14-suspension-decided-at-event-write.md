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

Both methods share one store helper and one SQL query (the page upsert, with the fire-time change below). `evaluateRule` returns `len(matched)` as its match count in every path, as now; the page writer's `written` count (events inserted or reopened) is not the run's match count.

### Resolution: `ResolveAlertEvent`

`ResolveAlertEvent` reads the org's suspension the same way, in its transaction after the feed lock, and reports a resolution as deliverable only when it changed a row recorded with delivery enabled and the org is not suspended. `evaluateRule` fans out a resolution whenever `ResolveAlertEvent` says so; it no longer also checks the hint. Activation does not run resolution detection (`suppressResolution`), as now.

A `ResolveAlertEvent` error (a database failure, now including the share-lock read) is returned from `evaluateRule` as an evaluation error, with the match and candidate counts it has, instead of being logged and skipped. The batch and EPSS paths then hold their cursor and evaluate the CVE again (PLAN.md §10.3, cursor advancement: a rule whose evaluation fails holds the cursor). A failed resolution fan-out (after the resolve committed) is still logged and skipped, as now.

### `evaluateRule`

`evaluateRule`'s `suppressDelivery` parameter becomes two meanings that are currently one flag:
- `activation`: record pages with `RecordActivationAlertEvents` and skip resolution detection (with `suppressResolution`, as now);
- `orgSuspendedHint`: try `RecordSuspendedOrgAlertEvents` first, and fall back to per-match recording when the org is no longer suspended.

The implementer chooses the parameter shape (two bools or a small mode type) to keep call sites readable; `evaluateRuleInChunks` and the three live paths pass the hint, `EvaluateActivation` passes activation.

### Fire times follow write order

Orphan recovery (`OrphanedAlertEvents`) skips an event superseded by a newer fire for the same rule and CVE by comparing `last_fired_at`. With #320, a new event takes `now()` (its transaction's start) and a reopen takes `statement_timestamp()`. A writer that waits between its transaction's start and its statement (on the feed lock, and with this PR also on the org row) can therefore write a later fire with an earlier time than a fire written before it. Codex reproduced this on PostgreSQL 18: writer A takes the feed lock and waits on the org row (held by an unrelated tier update); writer B's transaction starts and waits on the feed lock; A reopens an event and commits; B inserts at another hash with a time before A's. Recovery would then treat A as the newer fire, and, if A's fan-out had been lost, send the CVE's current row (B's version, possibly recorded suppressed during a suspension).

Both upserts (`RecordAlertEvent` and the page query) therefore set `first_fired_at` and `last_fired_at` of a new event to `statement_timestamp()`, as a reopen already sets `last_fired_at`. Each upsert statement starts after its transaction holds the org's feed lock, which is held to commit, so lock waits before the recording statement can no longer make a later fire's time earlier than an earlier fire's. This is subject to the clock: `statement_timestamp()` has microsecond resolution and follows the server's wall clock, so two fires can still get equal times (every row of one page statement gets the same time), and a clock step back can invert them. Recovery's strict `>` comparison treats equal times as not newer; that limitation stays until the fan-out PR replaces the comparison. `feed_seq` is not a substitute for fire order, since resolutions and merge renames also advance it.

The cost: orphan recovery's other heuristic counts an event as fanned out if a delivery was created no earlier than one minute before `last_fired_at`, and appending to a debounce batch keeps the batch's `created_at`. Moving a new event's time later by the writer's lock waits (normally milliseconds) moves that boundary, so an event whose batch was created just under a minute before its transaction started can now fall outside it, and recovery can fan an already-delivered event out again. This is the duplicate-delivery case the suspension design lists under "Out of scope" (late append to a debounce batch), made reachable by a few more milliseconds; the fan-out PR replaces the heuristic, and its tests must include this boundary case (recorded in the side-session notes).

### What this PR does and does not guarantee

It guarantees that whether a fire or a resolution is eligible for fan-out follows the org's suspension when its event is written. It does not change what happens after the commit: fan-out runs after the event commits, and the dispatcher returns success even when every channel upsert failed (logged), as on `dev`. Two gaps about the content of a delivery remain; both exist on `dev` today:
- **Live fan-out reads the CVE's current row.** `Dispatcher.Fanout` and `Dispatcher.FanoutResolution` (`internal/notify/dispatcher.go`) build the payload from the CVE row after the event commits. If the CVE changes in between (for example to a version then recorded suppressed during a suspension), a held delivery carries the newer content. The fan-out design stores each alert fire's payload, read in the matching statement; resolution payloads are not covered by it and stay a separate limitation.
- **Recovery builds its payload from the current row.** The fan-out design replaces this with the stored payload and replaces the timestamp comparison with supersession by the CVE's current material hash. That design's tests must include the interleaving above (recorded in the side-session notes for the fan-out PR).

## Docs

- `PLAN.md` §17 site admin API (the orgs bullet, "its rules are still evaluated but every fire is recorded with delivery suppressed"): the suspension that decides a fire or resolution is read when its event is written, under a share lock on the org row.
- `PLAN.md` §10.3 (the resolution notification requirement): a resolution is sent only if the org is not suspended when the event is resolved.
- `PLAN.md` §10.4 (silent activation reopens; the atomic-upsert paragraph that names the page upsert for "a suspended org's matches"): a suspended org's page is written only while the org is still suspended at the write, otherwise its matches are recorded one by one; a new event's fire times are the recording statement's start.
- `internal/store/queries/alert_rules.sql`, the comments on the two upserts that say a new event keeps its column defaults (they set `statement_timestamp()`; changed with the SQL in step 2b), and the comments on `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` ("org_suspended tells the evaluator to record a suspended org's fires with delivery suppressed"): `org_suspended` chooses the page path; the writing transaction decides suppression. Regenerate sqlc.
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
- In `internal/store`, through test helpers that call today's `RecordAlertEvent` with `suppressDelivery = false` and today's `ResolveAlertEvent`:
  - on a suspended org, the fire is recorded suppressed (today it is not), and the resolve of an unsuppressed open event reports no resolution (today it reports one);
  - **a suspend waits for a recording transaction:** (1) a separate transaction with RLS bypass locks an existing resolved event row (`SELECT … FOR UPDATE`); (2) start the record for that key with a bounded context and wait with `WaitForLockWait` until its `alert_events` statement waits (with the change it holds the feed lock and the org share lock); (3) start `AdminPatchOrg` (suspend) with a bounded context and wait until `UPDATE organizations SET suspended_at` waits on a lock; (4) release the event row; collect both results independently (not by completion order) and check the persisted state: the fire is recorded with delivery enabled and reported not suppressed, and the org is suspended. Today step (3) fails: the suspend does not wait.
  - **a writer waits for an uncommitted suspend:** (1) a transaction runs the suspend `UPDATE` and stays open; (2) start the record and wait until it waits on the org row; (3) commit the suspend; the fire is recorded suppressed. The same with an uncommitted unsuspend: recorded with delivery enabled. Today step (2) fails: the writer does not wait.
  - **fire times follow write order:** a transaction U runs an unrelated `UPDATE organizations SET tier = …` for the org and stays open; writer A (a reopen of a resolved event) starts and waits on the org row; writer B (a new event at another hash for the same rule and CVE) starts and waits on the feed lock (`waitForFeedLockWaiters`); commit U; both finish. B's `feed_seq` is greater than A's, and B's `last_fired_at` (and `first_fired_at`) are later than A's `last_fired_at`. Run it twice, as subtests: B through `RecordAlertEvent`, and B through the page writer (`RecordActivationAlertEvents`, its CVE ingested), since each insert path sets the times in its own SQL; both variants fail in step 2a and pass in step 2b. Today A does not wait on the org row, so this test needs the share lock to reproduce; it is red after the share lock is added and before the fire-time change, so run it at that point (step 2a below) and record the failure.
- In `internal/alert`, **resolve errors hold the cursor:** a test double makes `ResolveAlertEvent` return an error once on the batch path. The candidate CVE's `date_modified_canonical` and `date_match_inputs_changed` are both backdated beyond the 2-minute re-scan window (`cursorRescanWindow`) while still after the stored cursor, so a wrongly advanced cursor would not select it again. Assert: the run row records an error, the error log is captured and checked, the cursor's `Since` is unchanged and `HeldRuns` increased; on the next run the event resolves and the hold clears. Today the error is logged, the run succeeds and the cursor advances.

**Step 2, implement.** (2a) Add the share-lock read to `RecordAlertEvent` and `ResolveAlertEvent` and run the fire-order test: it fails (B's time is earlier). (2b) Set new events' fire times to `statement_timestamp()` in both upserts; the fire-order test passes. (2c) Finish the store and evaluator changes (signature, fan-out guard, page method, resolution errors), switch the helpers to the new signatures, and run everything. Tests that pass after the store change alone are characterization for the evaluator.

**Step 3, tests of the new page method,** written before it is implemented in (2c), so they are red by compilation; its behaviour is red through the evaluator tests in step 1:
- `RecordSuspendedOrgAlertEvents`: suspended org → writes the page suppressed and returns its count with `orgSuspended = true`; active org → writes nothing (no event, no feed position change) and returns `orgSuspended = false`.
- **Fallback page accounting** (in `internal/alert`; CVEs through `resolutionFixture.ingestScore` or `merge.Ingest`, since `ingestPatch` is private to `internal/store` tests): the stale hint says suspended and the org is active, for a page with an already-open event, a resolved event and a new event. The page method writes nothing; the resolved and new matches fire once each and are fanned out; the open event is unchanged; the run row's `matches_found` and `AlertMatchesTotal` increase by the number of matched candidates (3); resolution detection still runs after the fallback, including for a rule whose page has no matches.
- **Suspension during the fallback** (separate test, two new matches): the test double suspends the org after the first `RecordAlertEvent` that returns an event ID, and records which CVE that was. That CVE's fire is fanned out; the other is recorded suppressed and not fanned out. (Candidate order is not fixed, so the assertions use the observed order.)

**Existing tests (characterization).** Each test that passed `suppressDelivery = true` or relied on the hint keeps what it asserts. Where it needs a suppressed fire, it suspends the org for that write and unsuspends it before any assertion or fixture that expects an active org (for example the suppressed-then-unsuppressed reopen in `internal/store/alert_rule_test.go` around lines 203–242). In `internal/store/alert_event_activation_test.go` around lines 139–164, the first rule's per-event loop stays (it is the independent reference the page writer is compared against): suspend the org just before that loop and unsuspend it before `setUp("ActivationPageBatched")`. Activation-baseline resolution cases (for example the mixed-hash resolution in `alert_rule_test.go` around 745–792) seed their baseline through `RecordActivationAlertEvents` with an ingested CVE and resolve while the org is active, so a pass cannot come from a still-suspended org. `TestSuspendedOrg_*` and the activation tests pass unchanged in what they assert. Tests that compared a new event's `first_fired_at` or `last_fired_at` with `now()` of their own transaction are checked against statement-start times.

### Task 2: Docs

As in the Docs section.

## Verification

- Task 1: `./internal/store`, `./internal/alert`, `./internal/api`.
- Before the PR: merge `origin/dev`, then `go test ./... -count=1 -timeout=600s` with `web/dist` present, and `golangci-lint run --allow-parallel-runners`.
