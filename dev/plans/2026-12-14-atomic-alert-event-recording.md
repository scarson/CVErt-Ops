# Atomic alert event recording

Date: 2026-12-14. Branch `claude/atomic-match-recording`, PR to `dev`. Revised after codex review round 1.
First of three PRs Sam ordered on 2026-12-13: this one, then suspension decided at the event write, then the alert fan-out design (`dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md` on branch `claude/blissful-spence-dd6c1a`, which lists this PR under "Prerequisites"). No schema change.

## Problem

1. **A returning match can be lost to retention.** The evaluator records a match in two transactions (`internal/alert/evaluator.go`, `evaluateRule`): `InsertAlertEvent` (`ON CONFLICT DO NOTHING`), then, if the event already existed, `ReopenAlertEvent`. Retention (`CleanupAlertEvents`) takes no feed lock. If retention deletes an expired, resolved event after the insert saw it and before the reopen, the reopen finds nothing and the fire is not recorded until the CVE is evaluated again. For a rule whose only conditions are on EPSS that may be a long time.
2. **The same loss inside one page.** `RecordActivationAlertEvents` runs `InsertActivationAlertEvents` (`DO NOTHING`) and then `ReopenActivationAlertEvents` in one transaction, but `DO NOTHING` takes no lock on the existing row, so retention can delete it between the two statements. This method records activation-scan pages and also every match of a suspended org on the realtime, batch and EPSS paths (`evaluateRule` with `suppressDelivery`).
3. **Retention can delete an event that was just reopened.** `CleanupAlertEvents` picks expired rows in a CTE and deletes `USING doomed WHERE ae.id = doomed.id`. If a reopen updates the row after the CTE's snapshot, the `DELETE` re-checks only `ae.id = doomed.id` on the new row version and deletes the reopened event.

## Design

### One statement records a match

`InsertAlertEvent` and `ReopenAlertEvent` are replaced by one store method, `RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, suppressDelivery) (uuid.UUID, error)`, which takes the org's feed lock and then runs one statement:

```sql
INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq)
VALUES ($1, $2, $3, $4, true, $5, nextval('alert_event_feed_seq'))
ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
SET last_match_state  = true,
    suppress_delivery = EXCLUDED.suppress_delivery,
    last_fired_at     = statement_timestamp(),
    times_fired       = alert_events.times_fired + 1,
    feed_seq          = EXCLUDED.feed_seq
WHERE alert_events.last_match_state = false
RETURNING id;
```

- **Outcomes.** New key: inserts and returns the ID. Resolved event at the key: reopens it and returns the ID; `first_fired_at` is kept, and the other columns change as `ReopenAlertEvent` changes them. Open event: changes nothing and returns no row, which the store maps to `uuid.Nil`.
- **Concurrent delete.** `ON CONFLICT DO UPDATE` locks the conflicting row. If another transaction deletes that row, the statement waits for it and then retries the insert, recording the fire as a new event (PostgreSQL 18 docs, `INSERT … ON CONFLICT`: an atomic insert-or-update outcome under READ COMMITTED). With one statement there is no gap for retention to fall into.
- **Which caller gets the ID.** For one insert or one resolved-to-open transition, exactly one concurrent caller gets the ID; the others see the row they wrote and get `uuid.Nil`. A resolve that runs in between (it takes the same feed lock) makes the next call another resolved-to-open transition, and its winning caller gets the existing event's ID again, as today. The ID makes the evaluator eligible to fan out; this PR does not change what happens after that (fan-out and recovery are the fan-out design's subject).
- **Timestamps.** A new event keeps the column defaults (`now()`, the transaction's start), exactly as `InsertAlertEvent` sets them today. Orphan recovery (`OrphanedAlertEvents`) compares an event's `last_fired_at` with its deliveries' `created_at`, so moving new events' times would change which events it treats as orphaned; that heuristic is replaced in the fan-out PR, and this PR leaves new events' times as they are. A reopen sets `last_fired_at = statement_timestamp()`: the start of the recording statement, after the org's feed lock is acquired and before any row-lock wait inside the statement. Today the reopen runs in a second transaction that starts after the insert ends, so its `now()` is also later than the insert's; the statement start keeps a reopen's time after the feed-lock wait.
- **Feed positions.** `nextval` is drawn on every call, also when nothing is written; `InsertAlertEvent` does the same today on a conflict, so feed positions already have gaps and nothing relies on their absence. A reopen takes the drawn value (`EXCLUDED.feed_seq`) instead of a second `nextval`.

The evaluator calls `RecordAlertEvent` once per match in place of the two calls. `AlertRuleStore` loses `InsertAlertEvent` and `ReopenAlertEvent` and gains `RecordAlertEvent`.

### One statement records a page

`InsertActivationAlertEvents` and `ReopenActivationAlertEvents` are replaced by one query, `RecordActivationAlertEvents`, the same upsert over the page:

```sql
INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq)
SELECT sqlc.arg(org_id)::uuid, sqlc.arg(rule_id)::uuid, m.cve_id, m.material_hash, true, true,
       nextval('alert_event_feed_seq')
FROM (
    SELECT DISTINCT
           unnest(sqlc.arg(cve_ids)::text[])         AS cve_id,
           unnest(sqlc.arg(material_hashes)::text[]) AS material_hash
) m
WHERE EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = m.cve_id)
ORDER BY m.cve_id, m.material_hash
ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
SET last_match_state = true, suppress_delivery = true, last_fired_at = statement_timestamp(),
    times_fired = alert_events.times_fired + 1, feed_seq = EXCLUDED.feed_seq
WHERE alert_events.last_match_state = false;
```

- Two `unnest` calls in one select list run in lockstep and pair by position, as today. sqlc v1.30 does not accept the two-argument `unnest(a, b)` form, so the query keeps this one (codex checked both against the installed sqlc).
- `DISTINCT` is required: `ON CONFLICT DO UPDATE` refuses to affect one row twice in a statement, and a page can repeat a pair. A repeated pair is written once, as now.
- `ORDER BY` takes the row locks in a fixed order. Writers of one org also hold the feed lock, so the order matters only against retention, which never waits (below).
- `:execrows` counts rows inserted plus rows reopened; open events are not counted. The store method's contract (number of events inserted or reopened) is unchanged.

### Retention skips rows a writer holds

`CleanupAlertEvents` locks its candidates in the CTE:

```sql
WITH doomed AS (
    SELECT id FROM alert_events
    WHERE org_id = ANY(@org_ids::uuid[])
      AND first_fired_at < @cutoff::timestamptz
      AND last_fired_at < @cutoff::timestamptz
    ORDER BY first_fired_at LIMIT @batch_size::int
    FOR UPDATE SKIP LOCKED
)
DELETE FROM alert_events ae USING doomed WHERE ae.id = doomed.id;
```

- A row a writer has locked (being reopened, or held by the upsert) is skipped by this batch, not waited on. The runner repeats batches while rows are deleted, so a later batch or a later run deletes it if it is still expired.
- A row a writer reopened and committed after the CTE's snapshot is re-read when the CTE locks it, fails the age test on its new version, and is left out of `doomed`, so it is not deleted (it may stay locked until retention commits).
- Retention waits on no writer's row lock, and the rows its `DELETE` touches are the rows it already holds, so no wait cycle is possible between retention and the writers. A writer can wait on retention's rows until retention commits; if retention deleted the row, the upsert then inserts the fire as a new event.
- The guarantee covers events whose stored `first_fired_at` or `last_fired_at` is not before the cutoff (the test is `<`). Retention with a window of 0 days (`internal/retention/runner.go` accepts it) sets the cutoff at its own start, so an insert whose transaction began before that, or a reopen whose recording statement began before it, is still expired and can be deleted, as that policy asks.

### Unchanged, and its limits

- The feed lock (`LockAlertEventFeed`) is taken first in both writer transactions, as now. `ResolveAlertEvent` and the merge rename (`internal/merge/pipeline.go`) are unchanged.
- **Rename gap (accepted, not closed here).** The evaluator's `cveExists` check runs before the feed lock, and the page's `EXISTS (… cves …)` reads the statement's snapshot. A rename committed before them is seen and the CVE is skipped; a rename that commits after them can still leave one event under the retired ID. `evaluator.go` documents this; the merge rename discovers orgs from existing events and cannot protect an org it does not find. This PR does not change that.

## Docs

Each edit changes only the sentences that describe the changed behaviour, with no history wording ("previously", "now uses").
- `CLAUDE.md` and `AGENTS.md`, "Alert evaluation": the `alert_events` bullet describes the single-event upsert (`ON CONFLICT DO UPDATE … WHERE last_match_state = false RETURNING id`: an ID only for an insert or a reopen) and the page upsert (a count of rows inserted or reopened).
- `PLAN.md` §10: the exactly-once paragraph that names `ON CONFLICT DO NOTHING RETURNING id` and the reopen.
- `internal/alert/evaluator.go`: the `cursorRescanWindow` comment's idempotence sentence ("alert_events inserts are ON CONFLICT DO NOTHING, reopens apply only to resolved events…").
- `dev/implementation-pitfalls.md`: NOTIFY-14's fix text, NOTIFY-20's fix text, and the deduplication checklist line (`alert_events` UNIQUE … `ON CONFLICT DO NOTHING RETURNING id`) name the upsert; the cursor-overlap checklist line stays as it is. A new DB entry with two parts. First, a cleanup `DELETE … USING` a candidate CTE whose eligibility conditions (here the age) are only in the CTE deletes a row that was updated after the CTE's snapshot, because the outer `DELETE` re-checks only its own conditions (here the ID join) on the new row version; either lock the candidates in the CTE (`FOR UPDATE SKIP LOCKED`, used here) or repeat the eligibility conditions on the outer `DELETE` (as `CleanupNotificationDeliveries` repeats its status test). Second, an insert-or-update split into two statements loses the row to a concurrent delete between them; one `INSERT … ON CONFLICT DO UPDATE` does not. Checklist lines for both.
- `dev/implementation-log/`: one entry after each implementation commit (CLAUDE.md, "Development Workflow"), named per `dev/implementation-log/README.md`.

## Tasks

Each task is TDD: write the failing tests, run them to see them fail for the stated reason, implement, run the tests named under Verification, commit, then add the implementation-log entry and commit it. Use `sqlc generate` after changing `.sql` files and keep only the generated files with real changes (CLAUDE.md, "Code Generators in a CRLF Checkout"). Integration tests need Docker (testcontainers). Run `golangci-lint run --allow-parallel-runners` on changed packages before committing. Force every interleaving in a test with locks and `TestDB.WaitForLockWait` (`internal/testutil/lockwait.go`), never with sleeps or goroutine start order. Tests that need rows in `cves` create them through the merge pipeline with the `ingestPatch` helper in `internal/store/check_test.go` (it calls `merge.Ingest`); do not use or add raw `INSERT INTO cves` helpers (CLAUDE.md, "Test data seeding").

"Red first" means a test that fails on `dev` for the stated reason, run and seen failing before the change. Tests marked *characterization* describe behaviour `dev` already has and must keep; they pass before and after.

### Task 1: Retention skips rows a writer holds

Files: `internal/store/queries/retention.sql` (`CleanupAlertEvents`), `internal/store/retention_test.go`, regenerated `internal/store/generated/retention.sql.go`.

Tests (red first; both fail on `dev`):
- `TestCleanupAlertEvents_SkipsEventHeldByWriter`: an expired, resolved event and a second expired event. Transaction W (its own connection, bypass RLS) reopens the first (`UPDATE … SET last_match_state = true, last_fired_at = now()`) and stays open. `CleanupAlertEvents` (cutoff after the old fires) runs under a context timeout of a few seconds and must return without hitting it, having deleted the second event and not the first. Commit W; the first event exists, open, with its new `last_fired_at`. On `dev` cleanup waits on W's lock and hits the timeout.
- `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot`: forces the committed-update case. Create a test-only `BEFORE DELETE … FOR EACH STATEMENT` trigger on `alert_events` that calls `pg_advisory_xact_lock(<test key>)`; the test holds that advisory lock on its own connection. Start `CleanupAlertEvents` in a goroutine; wait with `WaitForLockWait` until it waits on the advisory lock (its snapshot is taken). Reopen the event in a committed transaction. Release the advisory lock. Cleanup returns, and the reopened event still exists. On `dev` the `DELETE` re-checks only the ID and deletes it. The trigger lives in the test's own database clone; drop it at the end anyway.
- Existing `TestCleanupAlertEvents_OrgFilter` and `TestCleanupAlertEvents_AgesFromLastFire` pass unchanged.

Change: add `FOR UPDATE SKIP LOCKED` to the CTE as in the design, and update the query comment: a row a writer holds is skipped by this batch, and a row reopened after the snapshot fails the age test when it is locked.

### Task 2: One statement records a match

Files: `internal/store/queries/alert_rules.sql` (replace `InsertAlertEvent` and `ReopenAlertEvent` with `RecordAlertEvent`), `internal/store/alert_rule.go` (method and `AlertRuleStore`), regenerated `internal/store/generated/alert_rules.sql.go`, `internal/alert/evaluator.go` (`evaluateRule`, and the `cursorRescanWindow` comment), and every test caller: `internal/alert/activation_page_test.go` and `evaluator_test.go` (test doubles implement `RecordAlertEvent`), `internal/alert/package_match_test.go`, `internal/api/alert_events_expand_test.go`, `alert_events_feed_test.go`, `alert_events_test.go`, `internal/store/alert_event_activation_test.go`, `alert_event_expand_test.go`, `alert_event_feed_test.go`, `alert_rule_test.go`. Search for `InsertAlertEvent(` and `ReopenAlertEvent(`; none may remain.

Order of work: (1) write the two red tests and the characterization tests below, all calling the test helper `recordMatch(ctx, orgID, ruleID, cveID, hash, suppress) uuid.UUID`, built first as today's protocol (`InsertAlertEvent`, then `ReopenAlertEvent` when it returned `uuid.Nil`); run them and record that the red tests fail for the stated reasons and the characterization tests pass; (2) implement `RecordAlertEvent`; (3) switch `recordMatch` to it and run everything; (4) convert the remaining callers and remove the old methods.

Red first, in `internal/store/alert_rule_test.go`:
- **Retention wins between the two steps** (the bug): an expired, resolved event (its CVE ingested with `ingestPatch`). Transaction R locks it (`SELECT … FOR UPDATE`) and stays open, the row still present. A goroutine records the match through a test helper `recordMatch(...) uuid.UUID`; wait with `WaitForLockWait(t, ctx, "alert_events", done)` until its statement waits on R (the substring matches both today's `UPDATE alert_events` and the upsert's `INSERT INTO alert_events`). R deletes the row and commits. The helper returns a new ID different from the deleted one, and the new row has `times_fired = 1` and `last_match_state = true`. On `dev` the insert's `DO NOTHING` passes the present row, the reopen waits on R and then finds nothing, and the helper returns `uuid.Nil`.
- **Reopen time is the recording statement's start**: a test-only `BEFORE UPDATE … FOR EACH ROW` trigger on `alert_events` records, into a test-only table, whether `NEW.last_fired_at = statement_timestamp()` when `OLD.last_match_state = false AND NEW.last_match_state = true` (both read inside the recording statement, so no clock readings from different transactions are compared). A holder transaction takes the org's feed lock (`pg_advisory_xact_lock` with the key `LockAlertEventFeed` uses); `recordMatch` reopens a resolved event in a goroutine; wait until it waits on the advisory lock; the holder commits, so the recording transaction's start and its recording statement's start differ. The trigger recorded `true`. On `dev` the reopen sets `now()`, the start of the reopen's transaction, which began before the feed-lock statement, so it recorded `false`. Drop the trigger and table at the end.

Characterization (behaviour `dev` has, through `recordMatch`):
- New key returns an ID; the row has `times_fired = 1`, `last_match_state = true`, the given `suppress_delivery`, and `first_fired_at = last_fired_at`.
- Open event at the key returns `uuid.Nil` and changes nothing (`times_fired`, `last_fired_at`, `feed_seq`, `suppress_delivery`).
- Resolved event at the key, with its fire times backdated by an hour first: returns the same ID; `last_match_state = true`, `times_fired` incremented, `last_fired_at` later than the backdated value, `first_fired_at` unchanged, `feed_seq` greater than before, `suppress_delivery` replaced by the argument (both values).
- Another material hash for an existing open event's CVE inserts a second event with a different ID; the original event's state is unchanged (look it up by its ID).
- One winner among concurrent callers: a holder transaction takes the org's feed lock; 8 goroutines call `recordMatch` for one resolved key; wait until at least two distinct sessions wait on that advisory lock (extend `waitForFeedLockWaiter` in `internal/store/alert_event_feed_test.go`, which reads `pg_locks` with the lock type, `classid`, `objid`, `objsubid` and `NOT granted`, to count distinct waiting PIDs); the holder commits. Exactly one call returns the ID, seven return `uuid.Nil`, none errors, and `times_fired` went up by one.
- Record, resolve, record (sequential, one new key): both records return the same ID, `times_fired` is 2, and the event is open at the end.
- Writer wins: the expired, resolved event is recorded (reopened) first; `CleanupAlertEvents` with a cutoff after the old fire then leaves it in place.
- Every characterization test above calls `recordMatch`, so after step (3) it runs against `RecordAlertEvent`; no test is left calling the old methods.
- The existing tests of reopen behaviour (search `ReopenAlertEvent` in `alert_rule_test.go`, `alert_event_feed_test.go`, `alert_event_activation_test.go`, `internal/alert/activation_page_test.go`) move to `RecordAlertEvent`, keeping what each asserts (feed position moves on reopen, suppress flag replaced, one concurrent reopener gets the ID). A test that asserted `ReopenAlertEvent` returns `uuid.Nil` for a missing key or another hash now asserts the insert of a distinct event and the original's unchanged state. Tests that compare timestamps across transactions backdate the fixture first rather than relying on two clock readings differing (`dev/testing-pitfalls.md`).

Change: the query and method as in the design. The method keeps the feed lock first, maps `sql.ErrNoRows` to `uuid.Nil`, wraps errors as `record alert event: %w`, and its doc comment states the three outcomes, the concurrent-delete behaviour and the one-winner rule. In `evaluateRule`, replace the insert-then-reopen block with one `RecordAlertEvent` call; keep the `cveExists` check and the fan-out condition `eventID != uuid.Nil`. Update the comments in `evaluateRule` and the `cursorRescanWindow` comment that describe the two calls.

### Task 3: One statement records a page

Files: `internal/store/queries/alert_rules.sql` (replace `InsertActivationAlertEvents` and `ReopenActivationAlertEvents` with `RecordActivationAlertEvents`), `internal/store/alert_rule.go` (`RecordActivationAlertEvents` runs the one query after the feed lock; doc comment says it records activation pages and suspended orgs' matches), regenerated code, `internal/store/alert_event_activation_test.go`.

Tests (red first):
- **Retention wins inside a page** (the bug): an expired, resolved event at one of the page's pairs, its CVE ingested with `ingestPatch` first (the page skips CVEs not in `cves`, which would skip the pair before it could wait). Transaction R locks it (`SELECT … FOR UPDATE`) and stays open. `RecordActivationAlertEvents` runs in a goroutine; wait with `WaitForLockWait(t, ctx, "alert_events", done)` until its statement waits on R. R deletes the row and commits. The call returns a count of 1 for that pair, and a new event exists for it with `times_fired = 1`. On `dev` the insert's `DO NOTHING` passes the existing row, the reopen waits on R and then finds nothing, and the count is 0.
- The existing activation tests (`alert_event_activation_test.go`, which already cover new, resolved, open, missing-CVE and repeated pairs) pass unchanged in what they assert.

Change: the query as in the design, and the method's doc comment updated to one statement.

### Task 4: Docs

Files: `CLAUDE.md`, `AGENTS.md`, `PLAN.md`, `dev/implementation-pitfalls.md`, and the implementation-log entry for this task. As in the Docs section.

## Verification

- Task 1: `go test ./internal/store -run 'TestCleanup' -count=1`, then `./internal/store` and `./internal/retention`.
- Task 2: `./internal/store`, `./internal/alert`, `./internal/api`.
- Task 3: `./internal/store`, then `./internal/alert` again, with `org_suspension_test.go`, `activation_page_test.go` and `reopen_event_test.go` among what it runs.
- Before the PR: `go test ./... -count=1 -timeout=600s` with the SPA build in `web/dist` (CLAUDE.md, "Worktree base branch"), and `golangci-lint run --allow-parallel-runners`.
