# Alert fan-out recorded on the event

Date: 2026-12-13, revised 2026-12-14. Status: approved by Sam on 2026-12-14 (the editorial-pass output, commit 8996ee50); implemented on branch `claude/alert-fanout-impl-7f13e9` by `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`. Reviewed in six rounds of codex review (gpt-6.3-astra, one session): three on the original design, three on the revision against the two prerequisite changes (see "Builds on"). After the approval, two wording corrections the editorial pass reported were applied, each making the text agree with the design's other sections: claim step 1 lists the `onlyIfOpen` condition, and the Guarantee says a recovery claim adds a fire once only when it commits.
Found during the org-suspension design (`dev/plans/2026-12-13-org-suspension-design.md`, "Out of scope"; merged as scarson/CVErt-Ops#305). Branch `claude/alert-fanout-on-event`.

## Builds on

Sam chose this order on 2026-12-13, on codex's recommendation. Both prerequisites change the event-writing statements this design extends:

1. **Atomic alert event recording** (scarson/CVErt-Ops#320, `dev/plans/2026-12-14-atomic-alert-event-recording.md`): `RecordAlertEvent` records a match in one `INSERT … ON CONFLICT DO UPDATE … WHERE alert_events.last_match_state = false RETURNING id` under the org feed lock. `RecordActivationAlertEvents` does the same over a page. Retention's `CleanupAlertEvents` locks its candidates with `FOR UPDATE SKIP LOCKED`.
2. **Suspension decided at the event write** (scarson/CVErt-Ops#324, `dev/plans/2026-12-14-suspension-decided-at-event-write.md`): `RecordAlertEvent(ctx, orgID, ruleID, cveID, hash) (id, suppressed, err)` and `ResolveAlertEvent` read the org's suspension with `GetOrgSuspendedForShare` after the feed lock. `RecordSuspendedOrgAlertEvents` writes a suspended org's page only while the org is still suspended, with per-match fallback. New events' fire times are `statement_timestamp()`.

## Problem

An alert event is written in one transaction (`RecordAlertEvent`). Its fan-out (`Dispatcher.Fanout`: one `UpsertDelivery` per bound channel) runs afterwards in separate transactions. If the process stops between the two, the event is never delivered. Orphan recovery (`OrphanedAlertEvents`, run by `Worker.runRecovery`) finds such events, but it has no record of which events were fanned out. It guesses: an event counts as fanned out if its rule has any alert delivery whose `created_at` is no earlier than the event's `last_fired_at` minus one minute. The guess is wrong in both directions.

Duplicate sends (the event was fanned out, recovery fans it out again):

1. **Late append to a debounce batch.** `UpsertDelivery` appends to the open batch for `(rule_id, channel_id)` and keeps the batch's `created_at`. An event appended more than a minute after the batch was created looks orphaned. While the batch is still open, recovery appends the same CVE to it again on every 5-minute pass, so the message lists the CVE several times. Once the batch is sent, recovery creates a new batch, and the CVE is sent a second time.
2. **Retention.** Deliveries are kept 90 days and events 365. Any open event older than 90 days on a rule with no later delivery is re-sent once its deliveries are deleted.
3. **Several recovery runners.** `serve` and `worker` each start a delivery worker that runs recovery (`cmd/cvert-ops/main.go`). So does every replica. Nothing stops two of them from fanning out the same orphan in the same pass.

Lost alerts (the fan-out was lost, recovery does not see it):

4. Any other alert delivery on the same rule created after the event fired hides the event, because the check is per rule, not per event.
5. A per-channel `UpsertDelivery` failure is logged and dropped. The other channels' deliveries then hide the event from recovery, so that channel never gets the alert.

Wrong content:

6. Recovery builds the payload from the CVE's current row. #305 skips an event that a newer fire for the same rule and CVE has superseded. It detects this by comparing `last_fired_at`, which can tie (one page statement gives every row the same time). If the CVE has changed and the evaluator has not yet run on the change, recovery sends the newer version's content under the older event. For a rule whose only conditions are on EPSS, an ordinary material change that leaves the EPSS score alone (a new severity, say) does not select the CVE for evaluation, so no newer fire may ever come.

## Guarantee

At most one committed enqueue per fire and bound channel: each fire of an event with delivery enabled is added to each channel's debounce batch at most once. It is added exactly once if its own fan-out commits. It is also added exactly once if a recovery claim of it commits, which requires its event to be open; a recovery claim that rolls back sends nothing, and if the event resolves before the next attempt the fire is not sent. It is retired without delivery for a reason listed below (superseded, rule inactive or unbound, rename collision, replaced by a reopen's payload). Recovery stops trying once the event resolves (see the payload states below). Outbound sending stays at-least-once, as PLAN.md §11.2 says: a process that stops after a receiver accepts a message and before `CompleteDelivery` commits sends it again after stuck-delivery recovery. Each channel's delivery is still an independent job with its own attempts and failures.

## Design

Store each fire's delivery payload on the event until it is fanned out. The fan-out takes the payload from the event in the transaction that writes the deliveries. A fire is therefore delivered once, with the content it fired with, whoever runs the fan-out.

### Schema (one migration)

- `alert_events.fanout_payload jsonb NULL`: the delivery snapshot (the JSON the dispatcher sends today) of the event's latest fire with delivery enabled, until a fan-out claims it or it is retired. It is set to null when claimed or retired. A reopen's payload replaces it. Its meaning depends on the event's state:

  | Event | `fanout_payload` | Meaning |
  |---|---|---|
  | open | not null | owed: the evaluator's fan-out and recovery can claim it |
  | resolved | not null | left over: only a fan-out the evaluator already called for a fire of the event (this fire's own, or a delayed one of an earlier fire, see decision 2 in "Decisions made after approval") can claim it; recovery does not, and retention deletes it with the event |
  | either | null | nothing to claim |

  Resolution therefore ends the recovery guarantee for a fire whose own fan-out did not commit (it stopped, rolled back, or found the org suspended). This matches `dev`, where recovery also skips resolved events.
- `CHECK (fanout_payload IS NULL OR NOT suppress_delivery)`, named, added `NOT VALID` and then validated.
- Partial index `alert_events_fanout_pending_idx ON alert_events (last_fired_at, id) WHERE fanout_payload IS NOT NULL AND last_match_state`, created and dropped `CONCURRENTLY` in a no-transaction migration, as `000062` does. It holds only the owed fan-outs of open events, which are what recovery scans (see Resolution and Recovery).
- Each statement can be run again after a partial failure, since the runner applies them one at a time. The column is added with `ADD COLUMN IF NOT EXISTS`. The constraint is dropped if it exists and added again. An index left invalid by a failed concurrent build is dropped (`DROP INDEX CONCURRENTLY IF EXISTS`) before `CREATE INDEX CONCURRENTLY IF NOT EXISTS`.
- Down migration drops the index, the constraint and the column, each `IF EXISTS`.
- Existing rows get null. Upgrading requires stopping every `serve` and `worker` process before migrating. It also requires starting only upgraded binaries. An old process writes events without a payload, which the new recovery never sees. An old recovery ignores the column. There are no deployed users, so no rolling-upgrade protocol is designed.

### Writers

The evaluator's event writers (`RecordAlertEvent`, the page writers, `ResolveAlertEvent`) and the merge rename hold the org's feed lock (`LockAlertEventFeed`), so their statements are ordered per org. Retention does not take it (see Retention).

| Statement | `fanout_payload` of the written event | Other events of the same org, rule and CVE |
|---|---|---|
| `RecordAlertEvent` (insert or reopen) | the payload passed in, or null when the fire is suppressed (the org's suspension read in the same transaction) | stale owed payloads set to null (superseded), only if a row was inserted or reopened |
| `RecordActivationAlertEvents`, `RecordSuspendedOrgAlertEvents` (the page upsert) | null | stale owed payloads set to null (superseded), for each row inserted or reopened |
| `ResolveAlertEvent` | unchanged | unchanged |
| Merge rename (`internal/merge/pipeline.go`), moved events | `cve_id` inside the payload rewritten to the new ID, or null if the new ID already has an open event for the same org and rule | unchanged |
| Merge rename, events left on the old ID by a same-hash collision (closed if open; already resolved ones too) | null (retired); only events that change from open to resolved get a new `feed_seq` | unchanged |

**Which payloads a fire supersedes.** Only a fire at the CVE's current `material_hash` retires anything. The current hash is `COALESCE(cves.material_hash, '')`, the form the candidate query uses, read in the same statement. Such a fire retires owed payloads on the other events of the same org, rule and CVE whose hash is not the current one. Write order alone is not version order: an evaluator that read the CVE before a change can write its event after an evaluator that read it after the change. A stale fire (its hash no longer current) therefore retires nothing. No fire retires an owed payload at the current hash. Requiring the firing row to be current matters when a third version is current. With an owed payload at B, the CVE back at an earlier hash C whose event is still open (so recording C fires nothing), and a delayed evaluator recording a stale fire at A, the payload at B survives (codex reproduced the loss without this condition on PostgreSQL 18). When neither the fire nor the owed event is at the current hash, the owed payload stays and is sent. This errs toward a possibly outdated alert over a lost one. A CVE that changes from A to B and fires at B retires the owed payload at A. This holds also when the fire at B is suppressed during a suspension, which is the case #305 guards. This rule replaces the newer-fire predicate (`last_fired_at` comparison) that #305 added to recovery. Supersession therefore no longer depends on fire times, which can tie or be inverted by a clock step. A CVE that returns to an earlier hash A fires either through a reopen in `RecordAlertEvent` or not at all. In the first case, it retires an owed payload at B. In the second, the event at A is still open, and the payload at B stays owed and is sent, as on `dev`.

**Statement form.** Each upsert becomes one statement with two sibling data-modifying CTEs and a top-level `SELECT`. In `RecordAlertEvent`, the inserted row's `fanout_payload` is the payload, or null when suppressed. The Go method passes null when the share-lock read found the org suspended. The conflict update sets `fanout_payload = EXCLUDED.fanout_payload`, so a reopen stores the reopening fire's payload:

```
WITH fired AS (INSERT … ON CONFLICT … DO UPDATE … WHERE alert_events.last_match_state = false
               RETURNING id, org_id, rule_id, cve_id, material_hash),
retired AS (
  UPDATE alert_events ae SET fanout_payload = NULL
  FROM cves c
  WHERE ae.fanout_payload IS NOT NULL
    AND c.cve_id = ae.cve_id AND ae.material_hash <> COALESCE(c.material_hash, '')
    AND EXISTS (SELECT 1 FROM fired f WHERE f.org_id = ae.org_id AND f.rule_id = ae.rule_id AND f.cve_id = ae.cve_id
                AND f.material_hash = COALESCE(c.material_hash, ''))
    AND NOT EXISTS (SELECT 1 FROM fired f WHERE f.id = ae.id))
SELECT id FROM fired;              -- RecordAlertEvent
SELECT count(*) FROM fired;        -- the page upsert, sqlc :one instead of :execrows
```

Retirement is driven only by the rows `fired` returns. An open event at the key (no row returned) therefore retires nothing, and neither does a CVE the page skips. A pair repeated in a page is de-duplicated (`SELECT DISTINCT`) and fires at most once. Inserted rows are not visible to `retired`'s scan. A reopened row is visible in its pre-update version and is excluded by `NOT EXISTS` over every fired ID. No row is therefore updated twice in the statement. `retired` locks only rows whose payload is owed, after the rows `fired` locked. Both are event rows of the same org, under the feed lock, so the order adds no cycle. `RecordAlertEvent` keeps returning no row for an open event, which the store maps to `uuid.Nil`. The page upsert keeps returning the number of rows inserted or reopened.

**Rename.** A rename moves events from a source ID onto the canonical ID (`moveAlertEvents` in `internal/merge/pipeline.go`). For each source event, the outcome depends on what the canonical ID already has for the same org and rule:
- **an event at the same hash, open or resolved:** the source event is not moved (the unique key would collide). It is closed on the old ID, so its payload is retired, as in the writer table. This is a retirement. If the canonical event is resolved, and a later evaluation finds the canonical CVE matching at that hash while the org is active, that evaluation reopens it as a new fire with its own payload. Otherwise (no match, the org suspended, or no evaluation selects the CVE, as for an EPSS-only rule when the EPSS score does not change), nothing replaces the retired alert;
- **an open event at another hash:** the source event moves, and its owed payload is retired. That CVE's alert is already sent, owed or suppressed (for example during a suspension), so an older fire of the source ID does not add a second one;
- **only resolved events at other hashes, or nothing:** the source event moves, and its payload's `cve_id` is rewritten to the canonical ID, so a newer match on the source ID is still delivered.

`migrateCVEPK` then marks the canonical CVE modified, so the batch evaluator re-evaluates it and the rules above apply to its next fire.

**Resolution leaves the payload.** `ResolveAlertEvent` does not change `fanout_payload`. The evaluator's own fan-out claim does not check whether the event is still open; recovery's claim does (see "Fan-out claims the payload"). Evaluation reads the candidates (which CVEs match). Only then does it list the rule's open events and resolve those whose CVE did not match. Another evaluator's fire recorded in between can therefore be resolved on a stale observation (a pre-existing race; see Out of scope). If resolution retired payloads, that stale resolve would discard the new fire's payload before its own fan-out claimed it. The alert would then be lost while the CVE still matches. Leaving the payload keeps what `dev` does: the fire's fan-out, already running after its commit, still enqueues its alert.

Recovery and retention treat a payload as owed only while its event is open (`last_match_state`). Recovery scans only open events. Retention deletes a resolved event whatever its payload. So recovery does not send late a fire whose fan-out was lost and whose CVE then stopped matching. This matches `dev`, where recovery also skips resolved events. A resolved event's leftover payload is replaced if the event reopens (a reopen stores the reopening fire's payload). Otherwise retention deletes it with the event.

Which resolutions are reported as deliverable does not change. A resolution is reported when the org is not suspended at the resolve and at least one resolved event was recorded with `suppress_delivery = false`. This holds even if its alert's fan-out was lost or retired. A resolution does not withdraw an alert already enqueued, and that alert can arrive after it, as on `dev`. Making a resolution depend on its alert having been enqueued, per channel, needs a record of each fire's recipients. That is a follow-up (see Out of scope).

### Building the payload at fire time

The payload is read in the candidate query, the same statement that matched the CVE, so it describes the version that matched. `candidateColumns` in `internal/alert/evaluator.go` (identity and post-filter fields) stays as it is, because dry-run look-back (`internal/alert/lookback.go`) appends its own columns to it and scans them. The evaluation path gets its own projection with its own scanner: `candidateColumns` plus the snapshot fields (`severity`, `cvss_v3_score`, `cvss_v4_score`, `epss_score`, `exploit_available`, `in_cisa_kev`). Dry-run and look-back keep theirs. The snapshot JSON type moves from `internal/notify` to `internal/store`, so the evaluator and the dispatcher build the same JSON. The evaluator marshals it for each match and passes it to `RecordAlertEvent` (a new `payload` parameter). `RecordAlertEvent` stores it unless the fire is suppressed. The `cveExists` check before each insert stays: it guards against a rename between the candidate query and the insert, as now.

This does not depend on the evaluator's dispatcher, which tests leave nil. An event with delivery enabled always stores its payload. With no dispatcher, the event is left for recovery, as a lost fan-out is. Activation and suspended-org fires are suppressed and store no payload.

### Fan-out claims the payload

`Dispatcher.Fanout(ctx, orgID, eventID)` (called by the evaluator right after the fire commits) and `Dispatcher.RecoverFanout(ctx, orgID, eventID)` (called by recovery) call one store method, `FanOutAlertEvent(ctx, orgID, eventID, onlyIfOpen, debounceSeconds)`. It runs in one bypass transaction. Recovery passes `onlyIfOpen = true`, so its claim also requires `last_match_state`. An event that resolves between recovery's scan and its claim is therefore not sent (codex reproduced the late send without this on PostgreSQL 18). The evaluator's own fan-out passes `false`, so a stale resolve committed between the fire and its fan-out does not stop it.

1. Claim: read the org's suspension with a share lock on the org row (`GetOrgSuspendedForShare`), then lock the event row and set `fanout_payload` to null, returning the old payload and `rule_id`. Do this only if the payload is not null, the org is not suspended, and, when `onlyIfOpen` is set (recovery), the event is open (`last_match_state`). No row means there is nothing to do: the fan-out was committed or retired by someone else, or the org is suspended (the payload stays for after unsuspend). Return without writing. The share lock keeps a suspension from committing while the claim waits for the event row. A suspension that commits after the claim does not undo it. The deliveries written are held by the delivery worker's claim until unsuspend, as #305 specifies for deliveries queued before a suspension.
2. List the recipients in one statement: the rule's bound, not-deleted channels, ordered by channel ID. The statement is joined to the rule and returns nothing if the rule is deleted or its status is `draft` or `disabled` (the statuses the channel-delete pre-flight treats as inactive, PLAN.md §11.3). One statement reads the rule's state and its bindings from one snapshot.
3. Run the debounce upsert for each recipient with the claimed payload. With no recipient, nothing is written and the obligation is retired.
4. Commit.

Recipients are the channels bound when the fan-out runs, as today. For a recovered event, that is when recovery runs. Rule state and bindings are read without locks, as of the recipient statement's snapshot. A change committed before that statement starts applies to this fan-out. A change committed after it applies from the next fan-out on.

If any upsert fails, the transaction rolls back and the payload stays for recovery. While the event stays open, no channel's delivery is lost (case 5), at the cost of all channels waiting for recovery. If the event resolves first, the payload is left over and not sent (see the payload states). `Fanout` returns the error. The evaluator logs it and goes on, as now.

Locks: the claim takes the org row (shared), one event row, then the debounce batch rows of the rule's channels in channel-ID order. Two fan-outs on the same rule therefore take the batch rows in the same order. Event writers take the feed advisory lock, the org row (shared) and then event rows, and never take batch rows. A suspend or unsuspend takes only the org row. The delivery worker takes batch rows with `SKIP LOCKED` and never takes event rows. No wait cycle is possible.

Resolution fan-out (`FanoutResolution`) is not changed. It has no recovery today and keeps its per-channel transactions.

### Recovery

`OrphanedAlertEvents` returns `(org_id, id, last_fired_at)` of events whose fan-out is owed. It returns them in `(last_fired_at, id)` order between a cursor and a bound, and skips suspended orgs:

```
WHERE ae.fanout_payload IS NOT NULL
  AND ae.last_match_state
  AND ae.last_fired_at < $bound
  AND (ae.last_fired_at, ae.id) > ($cursor_time, $cursor_id)
  AND org not suspended
ORDER BY ae.last_fired_at, ae.id
LIMIT $n
```

The worker keeps the traversal in memory. A traversal starts with the cursor before every row and the bound at the database's `now()` minus 5 minutes, read when it starts. Each pass returns the next page, the worker calls `RecoverFanout` for each ID, and the cursor moves to the last row returned, whether its fan-out succeeded or not. A pass that returns fewer rows than the limit ends the traversal, and the next pass starts a new one. Events that keep failing therefore cannot hold the head of the scan, and events that fire during a traversal, or an org unsuspended behind the cursor, are scanned by the next traversal. Each process traverses on its own; the claim makes that safe.

`RecoverFanout`'s claim re-checks everything that decides whether recovery sends (payload owed, event open, org not suspended), so a row that changed after the scan is skipped. If the event resolved and reopened in between, the claim takes the reopening fire's payload, which is then sent once, by whichever of recovery and that fire's own fan-out claims first.

Deliveries are not part of the condition, so batch appends (case 1), retention of deliveries (case 2) and other deliveries on the rule (case 4) have no effect. The payload is the fired version (case 6), including `description_primary` and the EPSS score at fire time, whether or not the evaluator ever runs on a later change.

### Retention

`CleanupAlertEvents`' candidate CTE (which locks its rows `FOR UPDATE SKIP LOCKED`, #320) also requires `(fanout_payload IS NULL OR NOT last_match_state)`: an open event whose fan-out is owed is kept. `FOR UPDATE` re-checks the CTE's conditions on the row's newest version when it locks it, so an event whose payload became owed after the CTE's snapshot (a reopen) is left out, as an event reopened after the snapshot already is for its age (implementation-pitfalls DB-28, cleanup deletes and split upserts). A suspended org's open owed events are therefore kept until it is unsuspended and recovery sends them. A resolved event is deleted by age whatever its payload, since recovery does not send it.

## Out of scope (pre-existing, not changed by this design)

- **Resolution for an alert that was never sent.** `ResolveAlertEvent` decides from the org's suspension at the resolve and the resolved events' `suppress_delivery`, not from whether the alert was enqueued, and `FanoutResolution` sends to the channels bound at resolution time. A channel can receive a resolution for an alert whose fan-out was lost or retired, or that fired before the channel was bound (including on a rule that had no channel when it fired). A fix needs each fire's recipients and their delivery outcome recorded, and gets its own design after this one lands. The retirement reasons this design adds do not change which resolutions are sent: an inactive rule is not evaluated and so does not resolve, and a superseded payload's alert is replaced by its CVE's newer fire, which on `dev` recovery also skipped (#305).
- **Stale resolution.** Evaluation reads the candidates and then resolves open events whose CVE did not match, without serializing that decision against other evaluators' recording. A fire recorded in between, or a match that returns at an already-open hash before the resolve, is resolved on a stale observation: a resolution can be sent while the CVE still matches, and the event stays resolved until the CVE is evaluated again. This design keeps the fire's own fan-out working in that case (resolution leaves the payload) but does not fix the race. Two attempts in review (resolving only events at observed feed positions) each left further cases open (codex review of this design, 2026-12-14); a fix needs the non-match re-validated under the feed lock, including post-filters and match inputs outside `material_hash`, and gets its own design.
- **Rename overtaking a match.** A rename that commits between `cveExists` and the insert still records one event under the old ID (accepted in `evaluator.go`), and recovery can then send that event's stored payload under the old ID. Closing it needs merge's per-CVE lock in every evaluation, which costs more than the rare case.

## Decisions made after approval (2026-12-22, for Sam's review)

A review of the implementation found two cases the approved text did not settle, and a deadlock in the merge rename that was on `dev` before this design. All three were decided while the branch was finished, not by Sam.

1. **A suspension committed while a claim waits: the claim reads the suspension under a share lock.** The claim read `organizations.suspended_at` in the same statement that locked the event row. A claim that waited for the row kept the value from its statement's snapshot, so a suspension committed during the wait was missed and the deliveries were written for a suspended org (reproduced with a held event row). The delivery worker would have held those deliveries, but after unsuspend they were sent even if the event had resolved or been superseded during the suspension, which claim step 1 rules out. `FanOutAlertEvent` runs `GetOrgSuspendedForShare` before the claim, as `RecordAlertEvent` and `ResolveAlertEvent` do before they write. A suspend waits for a claim in progress, and a claim waits for an uncommitted suspend and reads its result. Lock order is feed lock, org row, event row, batch rows on every path that takes two of them: the claim takes the last three, event writers the first three, a CVE rename the feed locks and event rows, and suspend and unsuspend the org row alone. Retention and the delivery worker skip locked rows. `alert_events` and `notification_deliveries` have no foreign key to `organizations`, so writing them locks no org row. Their foreign-key checks take `FOR KEY SHARE` on the rule row (events) and the channel row (deliveries), which does not conflict with a change of a rule's status or a channel's deletion mark. No cycle is possible.
2. **A delayed fan-out of an earlier fire: documented, no mechanism added.** The evaluator's fan-out names the event, not the fire. If an event fires (F1), resolves and reopens (F2) before F1's fan-out runs, that call claims F2's payload. F1's payload is gone (a reopen replaces it, a retirement the Guarantee lists), and F2 is sent once with its own content; F2's own fan-out and recovery find nothing. While the event is open this is the "reopen locks first" case of the claim-against-reopen test below. If the event resolved again and F2's own fan-out was lost, F1's call sends F2 after the resolution, where without F1's call it would not be sent. F2 was a real fire, and sending it is what F2's own fan-out would have done, so no fire is lost, duplicated or sent with another's content, and the payload table's "resolved, not null" row is worded to include it. Limiting each call to its own fire would need the fire's number (`times_fired`) returned by `RecordAlertEvent` and passed through `Dispatcher.Fanout` to the claim. It would only stop that one late alert, so it is left out.

3. **Two renames at once: each locks its orgs' feeds in order, or starts over.** `moveAlertEvents` took the feed locks of the orgs that had events under the old ID, in lock-key order, moved those events, and then looked again for orgs whose first event had committed meanwhile. It locked those while still holding the first set, out of order, so two renames could each wait for a lock the other held (reproduced; PostgreSQL aborted one merge, and a feed run stops its page at a merge that fails). The rename now runs each attempt from a savepoint. If another org has an event under the old ID after the move, it rolls back to the savepoint, which releases the locks and undoes the move, and locks the larger set in order. Which events move or close, and what happens to their payloads, is unchanged.

## Tests (written first)

Fixtures create CVEs through store methods or `SeedCorpus`, never raw inserts, and record events through the store methods under test, so each test exercises the real transitions. The rule fixtures used by delivery tests are made `active` and bound to their channel (today's helpers create draft rules and unbound channels, which the claim would retire). Each exclusion test has an eligible control in the same database, and delivery assertions check the exact payload entries per channel, not only row counts.

Migration (`migrations/`): existing rows get null; the constraint refuses a payload on a suppressed event; the index is valid; down then up works; running the up migration again over a fully or partly applied one (column present, index left invalid) succeeds.

Store:
- `RecordAlertEvent` stores the payload on insert and on reopen (the reopening fire's payload replaces any earlier one), or null when the org is suspended at the write; the page writers store null.
- A fire at the CVE's current hash (delivered, suppressed, or a page) nulls an owed payload at an older hash for the same rule and CVE, and leaves other CVEs' payloads alone. `RecordAlertEvent` returns the fired event's ID with zero, one and several older events present; an open event returns none.
- A stale fire (its hash no longer the CVE's current one, as when an evaluator read the CVE before a change) leaves an owed payload at the current hash in place: the test writes the current-hash event first, then the stale one, under suppressed and unsuppressed fires.
- A record of an open event (no row returned), a page with an already-open repeated pair, and a skipped CVE leave an owed payload of another hash in place. A previously unseen (or resolved) pair repeated in a page fires once, retires the other hash's owed payload, and counts once. A page with two hashes of one CVE plus an existing owed event retires without error. The page writers still return their affected-row counts.
- Resolve leaves an owed payload in place; which resolutions are reported as deliverable is unchanged (the existing resolution tests keep passing, now with a real fan-out before resolving). The claim still enqueues a resolved event's owed payload (the fire's own fan-out running after a resolve), recovery does not scan a resolved event, and a reopen replaces a leftover payload with the reopening fire's.
- Merge rename, one test per case: the canonical ID has an event at the same hash, open and then resolved (the source event is closed and its payload retired; with the resolved one, a re-evaluation that matches while the org is active reopens it and its fan-out sends, and one that does not match, or runs while the org is suspended, sends nothing); an open event at another hash, including a suppressed one (moved, payload retired); only resolved events at other hashes, and none (moved, payload kept with `cve_id` rewritten).
- A stale fire with a third version current: an owed payload at B; the CVE back at C, whose event is open; a delayed evaluator records a fire at A, once suppressed (the org suspended) and once not. The payload at B survives in both.
- A stale resolve does not lose a fire's alert: evaluator A reads the candidates (the CVE does not match) and pauses (a test double blocks after the candidate read); the CVE changes and evaluator B records a matching fire with its payload, holding its fan-out (a test double blocks `Dispatcher.Fanout`); A resumes and resolves B's event (the pre-existing race); B's fan-out then runs and enqueues B's alert with its stored payload, as on `dev`.
- `FanOutAlertEvent`: writes one delivery per channel with the stored payload and nulls it; a second call writes nothing; a suspended org's call writes nothing and keeps the payload; a deleted, draft or disabled rule retires it with no delivery; no bound channel retires it; a failed upsert rolls back every channel and keeps the payload.
- Two `FanOutAlertEvent` calls for the same event at the same time: one writes, the other writes nothing; when the first rolls back while the second waits, the second writes.
- Recovery after a resolve: recovery's scan returns an owed open event; the event resolves; `RecoverFanout` for that ID writes nothing (its claim requires an open event). The evaluator's `Fanout` for a resolved event's leftover payload still writes it.
- Claim against reopen, both lock orders, with distinguishable payloads and per-entry batch assertions: the claim locks first (the old payload is enqueued, the reopen stores its own, which is enqueued once later); the reopen locks first (the waiting claim takes the reopening fire's payload and the later claim finds nothing). A suppressed reopen while a claim waits leaves the claim nothing to send. A resolved event's leftover payload superseded by a newer fire before its delayed fan-out runs: the delayed fan-out writes nothing.
- Suspension, then resolution, then unsuspension: the first fire's own fan-out finds the org suspended and leaves the payload; the event resolves while suspended; after unsuspend, recovery sends nothing for it and retention deletes it by age (the documented end of the recovery guarantee).
- Merge rename with a resolved source event that still has a leftover payload and a same-hash canonical event: the payload is retired, a later `Fanout` for the source ID writes nothing, and the source event's `feed_seq` is unchanged.
- Two `FanOutAlertEvent` calls for different events on one rule with two channels, run at the same time against existing open batches, both commit.
- Recovery scan: returns an owed open event older than the bound; leaves out a younger one, a resolved one, a suspended org's, and a fanned-out one whose deliveries were deleted (case 2) or that was appended to a batch created 10 minutes before it fired (case 1); returns a lost event on a rule with another recent delivery (case 4); pages by `(last_fired_at, id)` with equal timestamps.
- Late-append boundary: an already-succeeded delivery whose debounce batch's `created_at` is between one minute before the event's transaction start and one minute before its recording statement's start. The delivery-time heuristic on `dev` re-fans that event (codex reproduced it on PostgreSQL 18); recovery here leaves it alone because its payload is null.
- Supersession without time order: (a) writer A takes the feed lock and reopens an unsuppressed event whose fan-out is then lost; writer B, whose transaction started earlier and waited, records a suppressed fire at the CVE's newer, current hash during a suspension; after unsuspend recovery sends nothing for A. (b) Equal fire times: record an unsuppressed fire with `RecordAlertEvent` and leave its payload owed, then record the superseding fire at the CVE's current hash, with a test-only trigger that sets both writes' `last_fired_at` to the same value; assert the times tie and the older payload is retired. (Page writes store no payload, so one page statement cannot produce this case.)
- Retention keeps an open owed event past the cutoff and deletes it once fanned out; it deletes a resolved event past the cutoff whatever its payload. An event whose payload becomes owed after the cleanup statement's snapshot is kept: use the statement-trigger gate from `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot`, but with a cutoff later than the reopening statement's time, so the reopened event is still expired by age and only its owed payload keeps it; then claim the payload and check that a cleanup with the same cutoff deletes it.

Worker and dispatcher (`internal/notify`):
- A lost fan-out is recovered once with the fired payload: the CVE row is changed after the fire, and the delivery carries the fire-time values. A second pass writes nothing.
- An event appended late to an open batch: recovery passes leave one entry for the CVE in the batch payload.
- An EPSS-only rule's lost fan-out is recovered after a non-EPSS change to the CVE.
- After unsuspend, an event superseded by a suppressed fire during the suspension is not sent; one that was not superseded is.
- Recovery traversal: continues past a full page of events whose fan-out fails; ends at a short page and starts again from the beginning; reaches an event behind the cursor after its org is unsuspended, on the next traversal; does not pass the bound while new events keep firing.

Evaluator (`internal/alert`): a matched CVE's event stores the snapshot read by the candidate query, and the fan-out sends it; with a nil dispatcher the event still stores its payload; a CVE that disappears before the insert is skipped; null and zero scores and an absent severity give the same JSON as the dispatcher builds today. Dry-run look-back is unchanged: `TestDryRunLookback_SeededCorpus` and `TestDryRunLookback_CandidateCap` run in the affected-package tests. Test doubles of the `Dispatcher` interface in `evaluator_test.go` and `resolution_notification_test.go`, the `RecordAlertEvent` overrides in `org_suspension_test.go`, `activation_page_test.go` and `evaluator_test.go` (which pass the payload through), and direct dispatcher calls in `internal/notify/dispatcher_test.go` and `resolution_test.go`, are updated to the new signatures. `TestStaleSuspensionHint_SuspendedDuringFallback` is rewritten for the claim: the org is suspended after the first fire is recorded and before its fan-out, so that fire keeps its payload and has no delivery while suspended, and the second fire is recorded suppressed with no payload; after unsuspend, recovery delivers exactly the first fire.

Existing orphan-recovery tests that set up the delivery-timestamp condition (`TestOrphanedAlertEvents`, `..._ReopenedEventWithoutNewDelivery`, `..._ResolutionDeliveryIsNotProofOfAlert`, `..._FailedOrCancelledDeliveryIsNotOrphan`, `..._SkipsSupersededEvent`, `..._SkipsSuspendedOrg`) are rewritten to the stored payload, keeping what each protects: a reopened event is recovered, a resolution delivery does not mark an alert as sent, an event whose delivery failed or was cancelled is not re-sent, a superseded event is not sent, and a suspended org's events wait.

## Docs

- PLAN.md §11.2: the guarantee above, and orphan recovery from the stored payload.
- PLAN.md §10.4: the page upsert's internal `RETURNING` feeds supersession while its result stays a count of rows inserted or reopened.
- CLAUDE.md and AGENTS.md, Notification delivery: replace the fan-out bullet ("`sync.WaitGroup` with independent per-channel error recording") with the distinction this design makes: the enqueue of an event's deliveries is one transaction over its channels in channel-ID order, and each channel's delivery attempts stay independent jobs (the worker `continue`s on one channel's failure).
- `dev/implementation-pitfalls.md`: a NOTIFY entry on inferring a fan-out from delivery timestamps (debounce appends keep `created_at`, retention deletes deliveries first, the check was per rule), with a checklist line.
- The suspension design's "Out of scope" entry is marked done.
- PLAN.md §10.4 and the `RecordAlertEvent` doc: a fire with delivery enabled stores its payload for fan-out.
- `dev/plans/2026-12-14-suspension-decided-at-event-write.md` lists the two content gaps this design closes; no change to that record.
