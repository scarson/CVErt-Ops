# Atomic alert event recording

Date: 2026-12-14. Branch `claude/atomic-match-recording`, PR to `dev`.
First of three PRs Sam ordered on 2026-12-13: this one, then suspension decided at the event write, then the alert fan-out design (`dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, which lists this PR under "Prerequisites"). No schema change.

## Problem

1. **A returning match can be lost to retention.** The evaluator records a match in two transactions (`internal/alert/evaluator.go`, `evaluateRule`): `InsertAlertEvent` (`ON CONFLICT DO NOTHING`), then, if the event already existed, `ReopenAlertEvent`. Retention (`CleanupAlertEvents`) takes no feed lock. If retention deletes an expired, resolved event between the two, the insert has already returned "exists" and the reopen finds nothing, so the fire is not recorded until the CVE is evaluated again. For a rule whose only conditions are on EPSS that may be a long time.
2. **The same loss inside one activation page.** `RecordActivationAlertEvents` runs `InsertActivationAlertEvents` (`DO NOTHING`) and then `ReopenActivationAlertEvents` in one transaction, but the `DO NOTHING` takes no lock on the existing row, so retention can delete it between the two statements.
3. **Retention can delete an event that was just reopened.** `CleanupAlertEvents` picks expired rows in a CTE and deletes `USING doomed WHERE ae.id = doomed.id`. If a reopen updates the row after the CTE read it, the `DELETE` waits on the row lock, re-checks only `ae.id = doomed.id` on the new row version, and deletes the reopened event.

## Design

### One statement records a match

`InsertAlertEvent` and `ReopenAlertEvent` are replaced by one store method, `RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, suppressDelivery) (uuid.UUID, error)`, backed by one statement under the org's feed lock:

```sql
INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq)
VALUES ($1, $2, $3, $4, true, $5, nextval('alert_event_feed_seq'))
ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
SET last_match_state  = true,
    suppress_delivery = EXCLUDED.suppress_delivery,
    last_fired_at     = now(),
    times_fired       = alert_events.times_fired + 1,
    feed_seq          = EXCLUDED.feed_seq
WHERE alert_events.last_match_state = false
RETURNING id;
```

- New key: inserts and returns the ID. Resolved event at the key: reopens it (same column changes as `ReopenAlertEvent` today) and returns the ID. Open event: changes nothing and returns no row, which the store maps to `uuid.Nil`. So the ID is returned exactly when the rule fired, as now, and fan-out stays exactly-once.
- Postgres decides insert-or-update atomically: `ON CONFLICT DO UPDATE` locks the conflicting row, and if a concurrent transaction deletes that row, the insert is retried and the fire is recorded as a new event (PostgreSQL docs, `INSERT … ON CONFLICT`, "atomic INSERT or UPDATE outcome" under READ COMMITTED). Retention can no longer fall between the two steps, because there is only one.
- `nextval` is drawn for every call, also when nothing is written; `InsertAlertEvent` does the same today on a conflict, so feed positions already have gaps and readers do not rely on their absence. A reopen takes the drawn value (`EXCLUDED.feed_seq`) instead of a second `nextval`.
- Concurrent callers with the same key serialize on the row lock (and the feed lock): only one gets the ID.

The evaluator calls `RecordAlertEvent` once per match in place of the two calls. `AlertRuleStore` loses `InsertAlertEvent` and `ReopenAlertEvent` and gains `RecordAlertEvent`. Test callers of the two old methods move to `RecordAlertEvent`; tests of reopen behaviour become tests of `RecordAlertEvent` on a resolved event.

### One statement records an activation page

`InsertActivationAlertEvents` and `ReopenActivationAlertEvents` are replaced by one query, `RecordActivationAlertEvents`, with the same upsert over the page:

```sql
INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq)
SELECT $org_id, $rule_id, m.cve_id, m.material_hash, true, true, nextval('alert_event_feed_seq')
FROM (SELECT DISTINCT cve_id, material_hash
      FROM unnest($cve_ids::text[], $material_hashes::text[]) AS p(cve_id, material_hash)) m
WHERE EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = m.cve_id)
ORDER BY m.cve_id, m.material_hash
ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
SET last_match_state = true, suppress_delivery = true, last_fired_at = now(),
    times_fired = alert_events.times_fired + 1, feed_seq = EXCLUDED.feed_seq
WHERE alert_events.last_match_state = false;
```

- `DISTINCT` is required: `ON CONFLICT DO UPDATE` refuses to affect one row twice in a statement, and a page can repeat a pair. A repeated pair is written once, as now.
- `ORDER BY` takes the row locks in a fixed order, so two writers of overlapping pages cannot wait on each other (all writers also hold the feed lock).
- `:execrows` counts rows inserted plus rows reopened; open events are not counted. The store method's contract (number of events inserted or reopened) is unchanged.
- Two-array `unnest` pairs by position, as the two `unnest` calls in the select list do today.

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

- A row a writer has locked (being reopened, or being recorded by the upsert) is skipped this run, not waited on, and a later run deletes it if it is still expired.
- `FOR UPDATE` re-checks the CTE's `WHERE` against the newest row version before locking it, so a row reopened and committed between the scan and the lock fails the age test and is not locked or deleted.
- Retention therefore never waits on a writer, and a writer only waits on retention's rows until retention commits. Retention's `DELETE` touches only rows it has already locked, so no wait cycle is possible between them.
- When retention wins (it locked and deleted the row first), a concurrent `RecordAlertEvent` waits, then inserts the fire as a new event, as described above.

### Unchanged

- The feed lock (`LockAlertEventFeed`) is taken first in both writer transactions, as now.
- `ResolveAlertEvent`, the merge rename (`internal/merge/pipeline.go`) and the activation scan's paging are unchanged.
- `CleanupAlertEvents`' signature and the retention runner are unchanged.

## Docs

- CLAUDE.md, "Alert evaluation": the `alert_events` bullet describes the single upsert (`ON CONFLICT DO UPDATE … WHERE last_match_state = false RETURNING id`, ID only for an insert or a reopen) in place of `ON CONFLICT DO NOTHING` followed by `ReopenAlertEvent`.
- PLAN.md §10 (the exactly-once paragraph that names `ON CONFLICT DO NOTHING RETURNING id` and the reopen): the same change.
- `dev/implementation-pitfalls.md`: NOTIFY-14's fix text names the upsert; a new DB entry on a retention `DELETE … USING` CTE that re-checks only the ID, so it deletes a row updated after the CTE read it, and on insert-then-update in two statements losing the row to a concurrent delete. Checklist lines for both.
- `dev/implementation-log/`: one entry for the PR.

## Tasks

Each task is TDD: write the failing tests, run them to see them fail for the stated reason, implement, run the package's tests, commit. Use `sqlc generate` after changing `.sql` files and keep only the generated files with real changes (CLAUDE.md, "Code Generators in a CRLF Checkout"). Integration tests need Docker (testcontainers). Run `golangci-lint run --allow-parallel-runners` on changed packages before committing.

### Task 1: Retention skips rows a writer holds

Files: `internal/store/queries/retention.sql` (`CleanupAlertEvents`), `internal/store/retention_test.go`, regenerated `internal/store/generated/retention.sql.go`.

Tests (red first; the first fails on `dev`):
- `TestCleanupAlertEvents_KeepsEventReopenedDuringCleanup`: an expired, resolved event. Transaction W (raw SQL on its own connection, bypass RLS) reopens it (`UPDATE … SET last_match_state = true, last_fired_at = now()`) and stays open. `CleanupAlertEvents` runs in a goroutine with the cutoff after the old fire. Commit W. Cleanup returns, and the event still exists. On `dev` cleanup waits on W's lock and then deletes the reopened row.
- `TestCleanupAlertEvents_SkipsLockedRowWithoutWaiting`: transaction W holds `SELECT … FOR UPDATE` on an expired event and stays open; `CleanupAlertEvents` returns within a short deadline (use a context timeout of a few seconds and fail if it is hit), deleting other expired rows but not W's; after W rolls back, a second cleanup deletes it.
- Existing `TestCleanupAlertEvents_OrgFilter` and `TestCleanupAlertEvents_AgesFromLastFire` pass unchanged.

Change: add `FOR UPDATE SKIP LOCKED` to the CTE as in the design, and update the query comment to say why (a writer's locked row is skipped; `FOR UPDATE` re-checks the age on the newest version).

### Task 2: One statement records a match

Files: `internal/store/queries/alert_rules.sql` (replace `InsertAlertEvent` and `ReopenAlertEvent` with `RecordAlertEvent`), `internal/store/alert_rule.go` (method and `AlertRuleStore`), regenerated `internal/store/generated/alert_rules.sql.go`, `internal/alert/evaluator.go` (`evaluateRule`), and every test caller: `internal/alert/activation_page_test.go` and `evaluator_test.go` (test doubles implement `RecordAlertEvent`), `internal/alert/package_match_test.go`, `internal/api/alert_events_expand_test.go`, `alert_events_feed_test.go`, `alert_events_test.go`, `internal/store/alert_event_activation_test.go`, `alert_event_expand_test.go`, `alert_event_feed_test.go`, `alert_rule_test.go`. Find them all with a search for `InsertAlertEvent(` and `ReopenAlertEvent(`; none may remain.

Tests (red first, in `internal/store/alert_rule_test.go`):
- New key returns an ID; the row has `times_fired = 1`, `last_match_state = true` and the given `suppress_delivery`.
- Open event at the key returns `uuid.Nil` and changes nothing (`times_fired`, `last_fired_at`, `feed_seq` unchanged).
- Resolved event at the key returns the same ID; `last_match_state = true`, `times_fired` incremented, `last_fired_at` advanced, `feed_seq` greater than before, `suppress_delivery` replaced by the argument (test both values).
- Concurrent `RecordAlertEvent` calls for one resolved key (start them together, e.g. 8 goroutines): exactly one returns the ID.
- Retention wins: an expired, resolved event; transaction R deletes it (`DELETE … WHERE id = …`) and stays open; `RecordAlertEvent` for that key runs in a goroutine and blocks; commit R; the call returns a new, different ID and the new row has `times_fired = 1`.
- Writer wins: the same event; `RecordAlertEvent` reopens it; `CleanupAlertEvents` with a cutoff after the old fire then leaves it in place.
- The existing tests of reopen behaviour (search `ReopenAlertEvent` in `alert_rule_test.go`, `alert_event_feed_test.go`, `alert_event_activation_test.go`) are converted to `RecordAlertEvent`, keeping what each asserts (feed position moves on reopen, suppress flag replaced, only one concurrent reopener gets the ID). A test that asserted `ReopenAlertEvent` returns `uuid.Nil` for a missing event now asserts that `RecordAlertEvent` inserts it.

Change: the query and method as in the design. The method keeps the feed lock first, maps `sql.ErrNoRows` to `uuid.Nil`, wraps errors as `record alert event: %w`, and its doc comment states the three outcomes and the concurrent-delete behaviour. In `evaluateRule`, replace the insert-then-reopen block with one `RecordAlertEvent` call; keep the `cveExists` check and the fan-out condition `eventID != uuid.Nil`. Update the `evaluateRule` comments that mention the two calls.

### Task 3: One statement records an activation page

Files: `internal/store/queries/alert_rules.sql` (replace `InsertActivationAlertEvents` and `ReopenActivationAlertEvents` with `RecordActivationAlertEvents`), `internal/store/alert_rule.go` (`RecordActivationAlertEvents` runs the one query after the feed lock), regenerated code, `internal/store/alert_event_activation_test.go`.

Tests (red first):
- A page with a new pair, a resolved pair, an open pair, a pair whose CVE is not in `cves`, and a repeated new pair: the count is 3 (new, repeated-new once, resolved); the open event is unchanged; no event exists for the missing CVE; every written event has `suppress_delivery = true`.
- Retention wins inside a page: an expired, resolved event at a page pair; transaction R deletes it and stays open; `RecordActivationAlertEvents` runs in a goroutine and blocks; commit R; the pair is recorded as a new event and counted.
- The existing activation tests pass unchanged in what they assert.

Change: the query as in the design (`DISTINCT`, two-array `unnest`, `ORDER BY`, `ON CONFLICT DO UPDATE … WHERE last_match_state = false`), and the method's doc comment updated to one statement.

### Task 4: Docs and implementation log

Files: `CLAUDE.md`, `PLAN.md`, `dev/implementation-pitfalls.md`, a new `dev/implementation-log/<UTC timestamp>-atomic-alert-event-recording.md` (naming in `dev/implementation-log/README.md`).

Change: as in the Docs section. Keep each edit to the sentences that describe the changed behaviour; no history wording ("previously", "now uses").

## Verification

- Per task: the package tests for `internal/store` (`-run` the touched tests while working, then the package) and, for Task 2, `internal/alert` and `internal/api`.
- Before the PR: `go test ./... -count=1 -timeout=600s` with the SPA build copied into `web/dist` (CLAUDE.md, "Worktree base branch"), and `golangci-lint run --allow-parallel-runners`.
