# Alert fan-out recorded on the event

Date: 2026-12-13, revised 2026-12-14. Status: proposed, awaiting Sam's approval. Reviewed in three rounds of codex review (gpt-6.3-astra, one session), then revised against the two prerequisite changes (see "Builds on").
Found during the org-suspension design (`dev/plans/2026-12-13-org-suspension-design.md`, "Out of scope"; merged as scarson/CVErt-Ops#305). Branch `claude/alert-fanout-on-event`.

## Builds on

Sam chose this order on 2026-12-13, on codex's recommendation. Both prerequisites change the event-writing statements this design extends:

1. **Atomic alert event recording** (scarson/CVErt-Ops#320, `dev/plans/2026-12-14-atomic-alert-event-recording.md`): `RecordAlertEvent` records a match in one `INSERT … ON CONFLICT DO UPDATE … WHERE alert_events.last_match_state = false RETURNING id` under the org feed lock; `RecordActivationAlertEvents` does the same over a page; retention's `CleanupAlertEvents` locks its candidates with `FOR UPDATE SKIP LOCKED`.
2. **Suspension decided at the event write** (branch `claude/suspension-at-event-write`, `dev/plans/2026-12-14-suspension-decided-at-event-write.md`): `RecordAlertEvent(ctx, orgID, ruleID, cveID, hash) (id, suppressed, err)` and `ResolveAlertEvent` read the org's suspension with `GetOrgSuspendedForShare` after the feed lock; `RecordSuspendedOrgAlertEvents` writes a suspended org's page only while the org is still suspended, with per-match fallback; new events' fire times are `statement_timestamp()`.

## Problem

An alert event is written in one transaction (`RecordAlertEvent`), and its fan-out (`Dispatcher.Fanout`: one `UpsertDelivery` per bound channel) runs afterwards in separate transactions. If the process stops between the two, the event is never delivered. Orphan recovery (`OrphanedAlertEvents`, run by `Worker.runRecovery`) finds such events, but it has no record of which events were fanned out. It guesses: an event counts as fanned out if its rule has any alert delivery whose `created_at` is no earlier than the event's `last_fired_at` minus one minute. The guess is wrong in both directions.

Duplicate sends (the event was fanned out, recovery fans it out again):

1. **Late append to a debounce batch.** `UpsertDelivery` appends to the open batch for `(rule_id, channel_id)` and keeps the batch's `created_at`. An event appended more than a minute after the batch was created looks orphaned. While the batch is still open, recovery appends the same CVE to it again on every 5-minute pass, so the message lists the CVE several times. Once the batch is sent, recovery creates a new batch and the CVE is sent a second time.
2. **Retention.** Deliveries are kept 90 days and events 365. Any open event older than 90 days on a rule with no later delivery is re-sent once its deliveries are deleted.
3. **Several recovery runners.** `serve` and `worker` each start a delivery worker that runs recovery (`cmd/cvert-ops/main.go`), as does every replica. Nothing stops two of them from fanning out the same orphan in the same pass.

Lost alerts (the fan-out was lost, recovery does not see it):

4. Any other alert delivery on the same rule created after the event fired hides the event, because the check is per rule, not per event.
5. A per-channel `UpsertDelivery` failure is logged and dropped. The other channels' deliveries then hide the event from recovery, so that channel never gets the alert.

Wrong content:

6. Recovery builds the payload from the CVE's current row. #305 skips an event that a newer fire for the same rule and CVE has superseded, by comparing `last_fired_at`, which can tie (one page statement gives every row the same time). And if the CVE has changed and the evaluator has not yet run on the change, recovery sends the newer version's content under the older event. For a rule whose only conditions are on EPSS, an ordinary material change that leaves the EPSS score alone (a new severity, say) does not select the CVE for evaluation, so no newer fire may ever come.

## Guarantee

One committed enqueue per delivered fire and bound channel: each fire of an event with delivery enabled is added to each channel's debounce batch exactly once, or is retired without delivery for a reason listed below. Outbound sending stays at-least-once, as PLAN.md §11.2 says: a process that stops after a receiver accepts a message and before `CompleteDelivery` commits sends it again after stuck-delivery recovery. Each channel's delivery is still an independent job with its own attempts and failures.

## Design

Store each fire's delivery payload on the event until it is fanned out. The fan-out takes the payload from the event in the transaction that writes the deliveries, so a fire is delivered once, with the content it fired with, whoever runs the fan-out.

### Schema (one migration)

- `alert_events.fanout_payload jsonb NULL`. Not null means the event's latest fire has delivery enabled and its fan-out is still owed; the value is that fire's delivery snapshot (the JSON the dispatcher sends today). It is set to null when the fan-out is committed or retired, so the payload is stored only while it is owed.
- `CHECK (fanout_payload IS NULL OR NOT suppress_delivery)`, named, added `NOT VALID` and then validated.
- Partial index `alert_events_fanout_pending_idx ON alert_events (last_fired_at, id) WHERE fanout_payload IS NOT NULL`, created and dropped `CONCURRENTLY` in a no-transaction migration, as `000062` does. It holds only owed fan-outs.
- Each statement can be run again after a partial failure, since the runner applies them one at a time: `ADD COLUMN IF NOT EXISTS`; the constraint is dropped if it exists and added again; an index left invalid by a failed concurrent build is dropped (`DROP INDEX CONCURRENTLY IF EXISTS`) before `CREATE INDEX CONCURRENTLY IF NOT EXISTS`.
- Down migration drops the index, the constraint and the column, each `IF EXISTS`.
- Existing rows get null. Upgrading requires stopping every `serve` and `worker` process before migrating and starting only upgraded binaries: an old process writes events without a payload, which the new recovery never sees, and an old recovery ignores the column. There are no deployed users, so no rolling-upgrade protocol is designed.

### Writers

The evaluator's event writers (`RecordAlertEvent`, the page writers, `ResolveAlertEvent`) and the merge rename hold the org's feed lock (`LockAlertEventFeed`), so their statements are ordered per org. Retention does not take it (see Retention).

| Statement | `fanout_payload` of the written event | Other events of the same org, rule and CVE |
|---|---|---|
| `RecordAlertEvent` (insert or reopen) | the payload passed in, or null when the fire is suppressed (the org's suspension read in the same transaction) | stale owed payloads set to null (superseded), only if a row was inserted or reopened |
| `RecordActivationAlertEvents`, `RecordSuspendedOrgAlertEvents` (the page upsert) | null | stale owed payloads set to null (superseded), for each row inserted or reopened |
| `ResolveAlertEvent` | null (retired) | unchanged |
| Merge rename (`internal/merge/pipeline.go`), moved events | `cve_id` inside the payload rewritten to the new ID, or null if the new ID already has an open event for the same org and rule | unchanged |
| Merge rename, events closed on the old ID | null (retired) | unchanged |

**Which payloads a fire supersedes.** A stale owed payload is one on another event of the same org, rule and CVE whose `material_hash` is no longer the CVE's current `material_hash` (`COALESCE(cves.material_hash, '')`, the form the candidate query uses), read in the same statement. Write order alone is not version order: an evaluator that read the CVE before a change can write its event after an evaluator that read it after the change. A fire therefore never retires an owed payload at the CVE's current hash, even when the fire itself is stale. A CVE that changes from A to B and fires at B retires the owed payload at A, including when the fire at B is suppressed during a suspension, which is the case #305 guards. This replaces the newer-fire predicate (`last_fired_at` comparison) that #305 added to recovery, so supersession no longer depends on fire times, which can tie or be inverted by a clock step. A CVE that returns to an earlier hash A fires through a reopen in `RecordAlertEvent` or not at all, and retires an owed payload at B in the first case. In the second, the event at A is still open and the payload at B stays owed and is sent, as on `dev`.

**Statement form.** Each upsert becomes one statement with two sibling data-modifying CTEs and a top-level `SELECT`. In `RecordAlertEvent` the inserted row's `fanout_payload` is the payload, or null when suppressed (the Go method passes null when the share-lock read found the org suspended), and the conflict update sets `fanout_payload = EXCLUDED.fanout_payload`, so a reopen stores the reopening fire's payload:

```
WITH fired AS (INSERT … ON CONFLICT … DO UPDATE … WHERE alert_events.last_match_state = false
               RETURNING id, org_id, rule_id, cve_id),
retired AS (
  UPDATE alert_events ae SET fanout_payload = NULL
  FROM cves c
  WHERE ae.fanout_payload IS NOT NULL
    AND c.cve_id = ae.cve_id AND ae.material_hash <> COALESCE(c.material_hash, '')
    AND EXISTS (SELECT 1 FROM fired f WHERE f.org_id = ae.org_id AND f.rule_id = ae.rule_id AND f.cve_id = ae.cve_id)
    AND NOT EXISTS (SELECT 1 FROM fired f WHERE f.id = ae.id))
SELECT id FROM fired;              -- RecordAlertEvent
SELECT count(*) FROM fired;        -- the page upsert, sqlc :one instead of :execrows
```

Retirement is driven only by the rows `fired` returns, so an open event at the key (no row returned) and a CVE the page skips retire nothing. A pair repeated in a page is de-duplicated (`SELECT DISTINCT`) and fires at most once. Inserted rows are not visible to `retired`'s scan; a reopened row is visible in its pre-update version and is excluded by `NOT EXISTS` over every fired ID, so no row is updated twice in the statement. `retired` locks only rows whose payload is owed, after the rows `fired` locked; both are event rows of the same org, under the feed lock, so the order adds no cycle. `RecordAlertEvent` keeps returning no row for an open event, which the store maps to `uuid.Nil`, and the page upsert keeps returning the number of rows inserted or reopened.

**Rename.** A rename moves events from a source ID onto the canonical ID. If the canonical ID already has an open event for the same org and rule, the moved event's owed payload is retired: that CVE's alert is already sent, owed or suppressed (for example during a suspension), so an older fire of the source ID does not add a second one. If the canonical ID has only resolved events, the moved payload is kept, so a newer match on the source ID is still delivered. `migrateCVEPK` then marks the canonical CVE modified, so the batch evaluator re-evaluates it and the rules above apply to its next fire.

`ResolveAlertEvent` retires an owed payload, so the payload is not claimed after the CVE stopped matching. An alert already added to a debounce batch, waiting out a retry, held for a suspended org or being sent is not withdrawn, and can still arrive after the resolution, as on `dev`. Which resolutions are delivered does not change: an event that was not suppressed still gets one, even if its alert's fan-out was lost or retired. Making a resolution depend on its alert having been enqueued, per channel, needs a record of each fire's recipients and is a follow-up (see Out of scope).

### Building the payload at fire time

The payload is read in the candidate query, the same statement that matched the CVE, so it describes the version that matched. `candidateColumns` in `internal/alert/evaluator.go` (identity and post-filter fields) stays as it is, because dry-run look-back (`internal/alert/lookback.go`) appends its own columns to it and scans them. The evaluation path gets its own projection, `candidateColumns` plus the snapshot fields (`severity`, `cvss_v3_score`, `cvss_v4_score`, `epss_score`, `exploit_available`, `in_cisa_kev`), with its own scanner; dry-run and look-back keep theirs. The snapshot JSON type moves from `internal/notify` to `internal/store`, so the evaluator and the dispatcher build the same JSON. The evaluator marshals it for each match and passes it to `RecordAlertEvent` (a new `payload` parameter), which stores it unless the fire is suppressed. The `cveExists` check before each insert stays: it guards against a rename between the candidate query and the insert, as now.

This does not depend on the evaluator's dispatcher, which tests leave nil: an event with delivery enabled always stores its payload, and with no dispatcher it is left for recovery, as a lost fan-out is. Activation and suspended-org fires are suppressed and store no payload.

### Fan-out claims the payload

`Dispatcher.Fanout(ctx, orgID, eventID)` calls one store method, `FanOutAlertEvent(ctx, orgID, eventID, debounceSeconds)`, which runs in one bypass transaction:

1. Claim: lock the event row and set `fanout_payload` to null, returning the old payload and `rule_id`, only if the payload is not null and the org is not suspended. No row means there is nothing to do: the fan-out was committed or retired by someone else, or the org is suspended (the payload stays for after unsuspend). Return without writing. A suspension that commits after the claim does not undo it: the deliveries written are held by the delivery worker's claim until unsuspend, as #305 specifies for deliveries queued before a suspension.
2. List the recipients in one statement: the rule's bound, not-deleted channels, ordered by channel ID, joined to the rule and returning nothing if the rule is deleted or its status is `draft` or `disabled` (the statuses the channel-delete pre-flight treats as inactive, PLAN.md §11.3). One statement reads the rule's state and its bindings from one snapshot.
3. Run the debounce upsert for each recipient with the claimed payload. With no recipient, nothing is written and the obligation is retired.
4. Commit.

Recipients are the channels bound when the fan-out runs, as today; for a recovered event that is when recovery runs. Rule state and bindings are read without locks, as of the recipient statement's snapshot: a change committed before that statement starts applies to this fan-out, and one committed after it applies from the next fan-out on.

If any upsert fails, the transaction rolls back and the payload stays for recovery: no channel's delivery is lost (case 5), at the cost of all channels waiting for recovery. `Fanout` returns the error; the evaluator logs it and goes on, as now.

Locks: the claim locks one event row, then the debounce batch rows of the rule's channels in channel-ID order. Two fan-outs on the same rule therefore take the batch rows in the same order. Event writers take the feed advisory lock and then event rows, and never batch rows; the delivery worker takes batch rows with `SKIP LOCKED` and never event rows. No wait cycle is possible.

Resolution fan-out (`FanoutResolution`) is not changed: it has no recovery today and keeps its per-channel transactions.

### Recovery

`OrphanedAlertEvents` returns `(org_id, id, last_fired_at)` of events whose fan-out is owed, in `(last_fired_at, id)` order between a cursor and a bound, skipping suspended orgs:

```
WHERE ae.fanout_payload IS NOT NULL
  AND ae.last_fired_at < $bound
  AND (ae.last_fired_at, ae.id) > ($cursor_time, $cursor_id)
  AND org not suspended
ORDER BY ae.last_fired_at, ae.id
LIMIT $n
```

The worker keeps the traversal in memory. A traversal starts with the cursor before every row and the bound at the database's `now()` minus 5 minutes, read when it starts. Each pass returns the next page, the worker calls `Fanout` for each ID, and the cursor moves to the last row returned, whether its fan-out succeeded or not. A pass that returns fewer rows than the limit ends the traversal, and the next pass starts a new one. Events that keep failing therefore cannot hold the head of the scan, and events that fire during a traversal, or an org unsuspended behind the cursor, are scanned by the next traversal. Each process traverses on its own; the claim makes that safe.

`Fanout` re-checks in its claim everything that decides whether to send, so a row that changed after the scan is skipped or retired correctly.

Deliveries are not part of the condition, so batch appends (case 1), retention of deliveries (case 2) and other deliveries on the rule (case 4) have no effect. The payload is the fired version (case 6), including `description_primary` and the EPSS score at fire time, whether or not the evaluator ever runs on a later change.

### Retention

`CleanupAlertEvents`' candidate CTE (which locks its rows `FOR UPDATE SKIP LOCKED`, #320) also requires `fanout_payload IS NULL`. `FOR UPDATE` re-checks the CTE's conditions on the row's newest version when it locks it, so an event whose payload became owed after the CTE's snapshot (a reopen) is left out, as an event reopened after the snapshot already is for its age (implementation-pitfalls DB-28, cleanup deletes and split upserts). A suspended org's owed events are therefore kept until it is unsuspended and recovery sends them.

## Out of scope (pre-existing, not changed by this design)

- **Resolution for an alert that was never sent.** `ResolveAlertEvent` decides from `suppress_delivery` alone, and `FanoutResolution` sends to the channels bound at resolution time. A channel can receive a resolution for an alert whose fan-out was lost or retired, or that fired before the channel was bound (including on a rule that had no channel when it fired). A fix needs each fire's recipients and their delivery outcome recorded, and gets its own design after this one lands. The retirement reasons this design adds do not change which resolutions are sent: an inactive rule is not evaluated and so does not resolve, and a superseded payload's alert is replaced by its CVE's newer fire, which on `dev` recovery also skipped (#305).
- **Rename overtaking a match.** A rename that commits between `cveExists` and the insert still records one event under the old ID (accepted in `evaluator.go`), and recovery can then send that event's stored payload under the old ID. Closing it needs merge's per-CVE lock in every evaluation, which costs more than the rare case.

## Tests (written first)

Fixtures create CVEs through store methods or `SeedCorpus`, never raw inserts, and record events through the store methods under test, so each test exercises the real transitions. The rule fixtures used by delivery tests are made `active` and bound to their channel (today's helpers create draft rules and unbound channels, which the claim would retire). Each exclusion test has an eligible control in the same database, and delivery assertions check the exact payload entries per channel, not only row counts.

Migration (`migrations/`): existing rows get null; the constraint refuses a payload on a suppressed event; the index is valid; down then up works; running the up migration again over a fully or partly applied one (column present, index left invalid) succeeds.

Store:
- `RecordAlertEvent` stores the payload on insert and on reopen (the reopening fire's payload replaces any earlier one), or null when the org is suspended at the write; the page writers store null.
- A fire at the CVE's current hash (delivered, suppressed, or a page) nulls an owed payload at an older hash for the same rule and CVE, and leaves other CVEs' payloads alone. `RecordAlertEvent` returns the fired event's ID with zero, one and several older events present; an open event returns none.
- A stale fire (its hash no longer the CVE's current one, as when an evaluator read the CVE before a change) leaves an owed payload at the current hash in place: the test writes the current-hash event first, then the stale one, under suppressed and unsuppressed fires.
- A record of an open event (no row returned), a page with an already-open repeated pair, and a skipped CVE leave an owed payload of another hash in place. A previously unseen (or resolved) pair repeated in a page fires once, retires the other hash's owed payload, and counts once. A page with two hashes of one CVE plus an existing owed event retires without error. The page writers still return their affected-row counts.
- Resolve nulls an owed payload; which resolutions are reported as deliverable is unchanged (the existing resolution tests keep passing, now with a real fan-out before resolving).
- Merge rename rewrites the payload's `cve_id` on a moved event; nulls it when the canonical ID has an open event for the org and rule (including a suppressed one at another hash); keeps it when the canonical ID has only a resolved event; nulls closed ones.
- `FanOutAlertEvent`: writes one delivery per channel with the stored payload and nulls it; a second call writes nothing; a suspended org's call writes nothing and keeps the payload; a deleted, draft or disabled rule retires it with no delivery; no bound channel retires it; a failed upsert rolls back every channel and keeps the payload.
- Two `FanOutAlertEvent` calls for the same event at the same time: one writes, the other writes nothing; when the first rolls back while the second waits, the second writes.
- Two `FanOutAlertEvent` calls for different events on one rule with two channels, run at the same time against existing open batches, both commit.
- Recovery scan: returns an owed event older than the bound; leaves out a younger one, a suspended org's, and a fanned-out one whose deliveries were deleted (case 2) or that was appended to a batch created 10 minutes before it fired (case 1); returns a lost event on a rule with another recent delivery (case 4); pages by `(last_fired_at, id)` with equal timestamps.
- Late-append boundary: an already-succeeded delivery whose debounce batch's `created_at` is between one minute before the event's transaction start and one minute before its recording statement's start. The delivery-time heuristic on `dev` re-fans that event (codex reproduced it on PostgreSQL 18); recovery here leaves it alone because its payload is null.
- Supersession without time order: (a) writer A takes the feed lock and reopens an unsuppressed event whose fan-out is then lost; writer B, whose transaction started earlier and waited, records a suppressed fire at the CVE's newer, current hash during a suspension; after unsuspend recovery sends nothing for A. (b) Two fires with equal `last_fired_at` (one page statement), the newer at the current hash: the older owed payload is retired.
- Retention keeps an owed event past the cutoff and deletes it once fanned out; an event whose payload becomes owed after the cleanup statement's snapshot (a reopen committed while cleanup waits, forced with the statement-trigger gate used in `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot`) is kept.

Worker and dispatcher (`internal/notify`):
- A lost fan-out is recovered once with the fired payload: the CVE row is changed after the fire, and the delivery carries the fire-time values. A second pass writes nothing.
- An event appended late to an open batch: recovery passes leave one entry for the CVE in the batch payload.
- An EPSS-only rule's lost fan-out is recovered after a non-EPSS change to the CVE.
- After unsuspend, an event superseded by a suppressed fire during the suspension is not sent; one that was not superseded is.
- Recovery traversal: continues past a full page of events whose fan-out fails; ends at a short page and starts again from the beginning; reaches an event behind the cursor after its org is unsuspended, on the next traversal; does not pass the bound while new events keep firing.

Evaluator (`internal/alert`): a matched CVE's event stores the snapshot read by the candidate query, and the fan-out sends it; with a nil dispatcher the event still stores its payload; a CVE that disappears before the insert is skipped; null and zero scores and an absent severity give the same JSON as the dispatcher builds today. Dry-run look-back is unchanged: `TestDryRunLookback_SeededCorpus` and `TestDryRunLookback_CandidateCap` run in the affected-package tests. Test doubles of the `Dispatcher` interface in `evaluator_test.go` and `resolution_notification_test.go`, and direct dispatcher calls in `internal/notify/dispatcher_test.go` and `resolution_test.go`, are updated to the new signatures.

Existing orphan-recovery tests that set up the delivery-timestamp condition (`TestOrphanedAlertEvents`, `..._ReopenedEventWithoutNewDelivery`, `..._ResolutionDeliveryIsNotProofOfAlert`, `..._FailedOrCancelledDeliveryIsNotOrphan`, `..._SkipsSupersededEvent`, `..._SkipsSuspendedOrg`) are rewritten to the stored payload, keeping what each protects: a reopened event is recovered, a resolution delivery does not mark an alert as sent, an event whose delivery failed or was cancelled is not re-sent, a superseded event is not sent, and a suspended org's events wait.

## Docs

- PLAN.md §11.2: the guarantee above, and orphan recovery from the stored payload.
- CLAUDE.md, Notification delivery: one line that the enqueue of an event's deliveries is one transaction and each channel's sending stays independent.
- `dev/implementation-pitfalls.md`: a NOTIFY entry on inferring a fan-out from delivery timestamps (debounce appends keep `created_at`, retention deletes deliveries first, the check was per rule), with a checklist line.
- The suspension design's "Out of scope" entry is marked done.
- PLAN.md §10.4 and the `RecordAlertEvent` doc: a fire with delivery enabled stores its payload for fan-out.
- `dev/plans/2026-12-14-suspension-decided-at-event-write.md` lists the two content gaps this design closes; no change to that record.
