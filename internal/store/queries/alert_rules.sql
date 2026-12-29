-- ABOUTME: sqlc queries for alert rule, run, and event management.
-- ABOUTME: Evaluator paths use bypass_rls worker transactions; HTTP paths use org-scoped transactions.

-- name: CreateAlertRule :one
INSERT INTO alert_rules (
    org_id, name, logic, conditions, watchlist_ids, dsl_version,
    has_epss_condition, is_epss_only, status
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: GetAlertRule :one
SELECT * FROM alert_rules
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
LIMIT 1;

-- name: GetAlertRuleForUpdate :one
-- Locks the rule for an edit computed from the values read. A fire or a resolve of the rule
-- waits for the edit, and then finds the rule changed (LockAlertRuleIfUnchanged). Unlike FOR
-- UPDATE, this does not hold up the foreign-key checks of the rule's other child rows.
SELECT * FROM alert_rules
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
FOR NO KEY UPDATE;

-- name: UpdateAlertRule :one
-- Updates mutable rule fields. has_epss_condition and is_epss_only are
-- recomputed by the compiler on each DSL change and passed here.
-- status is included so the caller can transition atomically (e.g. "activating").
UPDATE alert_rules
SET name                       = $3,
    logic                      = $4,
    conditions                 = $5,
    watchlist_ids              = $6,
    has_epss_condition         = $7,
    is_epss_only               = $8,
    status                     = $9,
    updated_at                 = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteAlertRule :exec
UPDATE alert_rules
SET deleted_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: SetAlertRuleStatus :exec
UPDATE alert_rules
SET status     = $3,
    updated_at = now()
WHERE id = $1 AND org_id = $2;

-- name: SetAlertRuleStatusIfUnchanged :execrows
-- Changes the status of a rule read earlier, only if it still has the status and the
-- definition that were read: every column its matches are compiled from. The columns are
-- compared rather than updated_at, so a rename since the read does not void the change.
UPDATE alert_rules
SET status     = @status,
    updated_at = now()
WHERE id = @id AND org_id = @org_id AND status = @read_status AND deleted_at IS NULL
  AND logic = @logic
  AND conditions = @conditions
  AND COALESCE(watchlist_ids, '{}') = COALESCE(@watchlist_ids::uuid[], '{}')
  AND dsl_version = @dsl_version;

-- name: LockAlertRuleIfUnchanged :one
-- Locks a rule read earlier until the transaction ends, if it still has the status and the
-- definition that were read, compared as SetAlertRuleStatusIfUnchanged compares them;
-- otherwise it returns no row. FOR SHARE makes an edit wait for the transaction, and the
-- statement waits for an uncommitted edit and compares its result. Transactions that write
-- events of the rule do not wait for each other here.
SELECT id FROM alert_rules
WHERE id = @id AND org_id = @org_id AND status = @read_status AND deleted_at IS NULL
  AND logic = @logic
  AND conditions = @conditions
  AND COALESCE(watchlist_ids, '{}') = COALESCE(@watchlist_ids::uuid[], '{}')
  AND dsl_version = @dsl_version
FOR SHARE;

-- name: LockCVEForShare :exec
-- Locks the CVE's row until the transaction ends, so that a merge, a rename or an EPSS score
-- update of the CVE waits, and waits for one that is not committed. Changes nothing, and
-- locks nothing if the CVE does not exist.
SELECT cve_id FROM cves WHERE cve_id = $1 FOR SHARE;

-- name: ListActiveRulesForEvaluation :many
-- Loads all active non-EPSS-only rules across all orgs for realtime and batch evaluation.
-- Called from worker (bypass_rls); no org_id filter. org_suspended chooses how the
-- evaluator first tries to record a rule's matches (a suspended org's as one page); the
-- transaction that writes each event reads the suspension again and decides suppression.
SELECT sqlc.embed(alert_rules), (o.suspended_at IS NOT NULL)::boolean AS org_suspended
FROM alert_rules
JOIN organizations o ON o.id = alert_rules.org_id
WHERE alert_rules.status = 'active' AND alert_rules.is_epss_only = false AND alert_rules.deleted_at IS NULL
ORDER BY alert_rules.id;

-- name: ListActiveRulesForEPSS :many
-- Loads all active rules with EPSS conditions across all orgs for EPSS evaluation.
-- Called from worker (bypass_rls); no org_id filter. org_suspended chooses how the
-- evaluator first tries to record a rule's matches (a suspended org's as one page); the
-- transaction that writes each event reads the suspension again and decides suppression.
SELECT sqlc.embed(alert_rules), (o.suspended_at IS NOT NULL)::boolean AS org_suspended
FROM alert_rules
JOIN organizations o ON o.id = alert_rules.org_id
WHERE alert_rules.status = 'active' AND alert_rules.has_epss_condition = true AND alert_rules.deleted_at IS NULL
ORDER BY alert_rules.id;

-- name: InsertAlertRuleRun :one
INSERT INTO alert_rule_runs (rule_id, org_id, path, status, started_at)
VALUES ($1, $2, $3, 'running', now())
RETURNING *;

-- name: UpdateAlertRuleRun :exec
UPDATE alert_rule_runs
SET status               = $2,
    finished_at          = now(),
    candidates_evaluated = $3,
    matches_found        = $4,
    error_message        = $5
WHERE id = $1;

-- name: LockAlertEventFeed :exec
-- Takes the org's alert-event feed lock until the transaction ends. Run it before any
-- statement that draws a feed_seq, so positions become visible in position order.
SELECT pg_advisory_xact_lock(1178944836, hashtext(sqlc.arg(org_id)::uuid::text));

-- name: SetAlertEventPayload :exec
-- Replaces the delivery payload that RecordAlertEvent stored for an event earlier in the same
-- transaction, which still holds the event's row.
UPDATE alert_events SET fanout_payload = sqlc.arg(fanout_payload)::jsonb
WHERE id = sqlc.arg(id) AND org_id = sqlc.arg(org_id);

-- name: RecordAlertEvent :one
-- Records that the rule matched the CVE at material_hash. A new key inserts an open event;
-- a resolved event at the key reopens, keeping first_fired_at, with last_fired_at set to
-- this statement's start; an open event is left unchanged and no row is returned. The id
-- is returned only when this statement inserted or reopened the event, so of concurrent
-- callers exactly one receives it for each insert or reopen; that caller fans out if the
-- fire was recorded with suppress_delivery = false ($5, the org's suspension).
-- DO UPDATE locks the conflicting row: if another transaction deletes it,
-- the statement waits and then inserts. A position is drawn on every call, and an
-- inserted or reopened event takes it, so a feed poller sees the fire. A new event's
-- first_fired_at and last_fired_at are this statement's start, as a reopen's
-- last_fired_at is: the statement runs after its transaction holds the feed lock, so
-- lock waits cannot give a fire written after another an earlier time. An inserted or
-- reopened event stores fanout_payload, the fire's delivery payload for its fan-out, or
-- null for a suppressed fire. A reopen replaces any earlier payload, including one left
-- over on the resolved event. A fire at the CVE's current material_hash (cves, read in
-- this statement, with the empty string for a CVE row whose material_hash is null)
-- supersedes the rule's events for the CVE at other hashes: retired sets their stored
-- payloads, owed or left over on a resolved event, to null, delivered or suppressed fire
-- alike. A stale fire, at a hash no longer current, retires nothing, and no payload at
-- the current hash is retired. A fire for a CVE missing from cves retires nothing
-- either: the inner join with cves leaves that CVE's events out. Retirement is driven
-- only by the row fired returns, so a record of an open event retires nothing. The
-- inserted row is not visible to retired's scan, and a reopened row, visible in its
-- version before this statement, is excluded by ID, so no row is updated twice. retired
-- locks only rows of the same org that store a payload, after the row fired locked,
-- under the feed lock. The caller holds the org's feed lock (LockAlertEventFeed), taken
-- before this statement locks the row.
WITH fired AS (
    INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq,
                              first_fired_at, last_fired_at, fanout_payload)
    VALUES ($1, $2, $3, $4, true, $5, nextval('alert_event_feed_seq'), statement_timestamp(), statement_timestamp(),
            sqlc.narg(fanout_payload)::jsonb)
    ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
    SET last_match_state  = true,
        resolved_at       = NULL,
        suppress_delivery = EXCLUDED.suppress_delivery,
        last_fired_at     = statement_timestamp(),
        times_fired       = alert_events.times_fired + 1,
        feed_seq          = EXCLUDED.feed_seq,
        fanout_payload    = EXCLUDED.fanout_payload
    WHERE alert_events.last_match_state = false
    RETURNING id, org_id, rule_id, cve_id, material_hash
),
retired AS (
    UPDATE alert_events ae SET fanout_payload = NULL
    FROM cves c
    WHERE ae.fanout_payload IS NOT NULL
      AND c.cve_id = ae.cve_id AND ae.material_hash <> COALESCE(c.material_hash, '')
      AND EXISTS (SELECT 1 FROM fired f WHERE f.org_id = ae.org_id AND f.rule_id = ae.rule_id AND f.cve_id = ae.cve_id
                  AND f.material_hash = COALESCE(c.material_hash, ''))
      AND NOT EXISTS (SELECT 1 FROM fired f WHERE f.id = ae.id)
)
SELECT id FROM fired;

-- name: RecordActivationAlertEvents :one
-- Records a page of matches with suppress_delivery = true, pairing cve_ids and
-- material_hashes by position: two unnest calls in one select list advance together.
-- Each pair gets the outcome RecordAlertEvent gives one match: a new key inserts an open
-- event, a resolved event reopens with last_fired_at set to this statement's start, and
-- an open event is left unchanged. The result is the number of events inserted or
-- reopened. DISTINCT writes a pair repeated in the page once, since DO UPDATE cannot
-- affect one row twice in a statement. DO UPDATE locks a conflicting row: if another
-- transaction deletes it, the statement waits and then inserts. ORDER BY takes the row
-- locks in a fixed order. A CVE no longer in cves is skipped: a late-binding merge can
-- rename a CVE after the candidate query returned it, and an event under the old ID could
-- never resolve. A new event's first_fired_at and last_fired_at are this statement's
-- start, as in RecordAlertEvent. A page fire is suppressed, so it stores no fan-out
-- payload: a new event's fanout_payload is null, and a reopen replaces any payload left
-- over on the resolved event with null. Each pair inserted or reopened at its CVE's
-- current material_hash supersedes the rule's events for that CVE at other hashes, as in
-- RecordAlertEvent: retired sets their stored payloads, owed or left over on a resolved
-- event, to null. Retirement is driven only by the rows fired returns, so an already-open
-- pair and a skipped CVE retire nothing. Inserted rows are not visible to retired's scan,
-- and reopened rows, visible in their versions before this statement, are excluded by
-- ID, so no row is updated twice. retired locks only rows of the same org that store a
-- payload, after the rows fired locked, under the feed lock.
-- The caller holds the org's feed lock (LockAlertEventFeed), taken before this statement
-- locks rows.
WITH fired AS (
    INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, feed_seq,
                              first_fired_at, last_fired_at)
    SELECT sqlc.arg(org_id)::uuid, sqlc.arg(rule_id)::uuid, m.cve_id, m.material_hash, true, true,
           nextval('alert_event_feed_seq'), statement_timestamp(), statement_timestamp()
    FROM (
        SELECT DISTINCT
               unnest(sqlc.arg(cve_ids)::text[])         AS cve_id,
               unnest(sqlc.arg(material_hashes)::text[]) AS material_hash
    ) m
    WHERE EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = m.cve_id)
    ORDER BY m.cve_id, m.material_hash
    ON CONFLICT (org_id, rule_id, cve_id, material_hash) DO UPDATE
    SET last_match_state  = true,
        resolved_at       = NULL,
        suppress_delivery = true,
        last_fired_at     = statement_timestamp(),
        times_fired       = alert_events.times_fired + 1,
        feed_seq          = EXCLUDED.feed_seq,
        fanout_payload    = NULL
    WHERE alert_events.last_match_state = false
    RETURNING id, org_id, rule_id, cve_id, material_hash
),
retired AS (
    UPDATE alert_events ae SET fanout_payload = NULL
    FROM cves c
    WHERE ae.fanout_payload IS NOT NULL
      AND c.cve_id = ae.cve_id AND ae.material_hash <> COALESCE(c.material_hash, '')
      AND EXISTS (SELECT 1 FROM fired f WHERE f.org_id = ae.org_id AND f.rule_id = ae.rule_id AND f.cve_id = ae.cve_id
                  AND f.material_hash = COALESCE(c.material_hash, ''))
      AND NOT EXISTS (SELECT 1 FROM fired f WHERE f.id = ae.id)
)
SELECT count(*) FROM fired;

-- name: GetOpenAlertEvents :many
-- Returns the rule's open events for the given CVEs. A CVE appears once for each material
-- hash it has an open event at.
SELECT cve_id, material_hash FROM alert_events
WHERE rule_id = @rule_id AND org_id = @org_id AND last_match_state = true
  AND cve_id = ANY(@cve_ids::text[]);

-- name: ResolveAlertEvent :many
-- Marks the CVE's still-matching events as no longer matching and returns the
-- suppress_delivery flag of each one it changed. A row already resolved is left out,
-- and a concurrent resolver waits on the row lock and then finds nothing to change.
-- A resolved event moves to a new feed position, so a feed poller sees it close, and
-- stores this statement's start in resolved_at, from which retention counts its age. The
-- caller holds the org's feed lock (LockAlertEventFeed), taken before this statement
-- locks the rows.
UPDATE alert_events
SET last_match_state = false,
    resolved_at      = statement_timestamp(),
    feed_seq         = nextval('alert_event_feed_seq')
WHERE rule_id = $1 AND org_id = $2 AND cve_id = $3 AND last_match_state = true
RETURNING suppress_delivery;

-- name: ClaimAlertEventPayload :one
-- Claims the event's stored fan-out payload: locks the event row and sets fanout_payload
-- to null, returning the payload as it was before the claim and the event's rule_id. It
-- claims only a payload that is not null and, with only_if_open (recovery), only of an
-- open event; otherwise it returns no row and changes nothing. FOR UPDATE under READ
-- COMMITTED re-checks those conditions on the row's newest version after a wait: a claim
-- that waited on a committed claim finds a null payload and returns no row, and one that
-- waited on a claim that rolled back finds the payload and claims it. A claim that waited
-- on a reopen takes the reopening fire's payload. The caller has read, in this
-- transaction, that the org is not suspended (GetOrgSuspendedForShare): its share lock on
-- the org row keeps a suspension from committing while this statement waits.
WITH claimed AS (
    SELECT id, rule_id, fanout_payload FROM alert_events
    WHERE alert_events.id = sqlc.arg(id) AND alert_events.org_id = sqlc.arg(org_id)
      AND fanout_payload IS NOT NULL
      AND (NOT sqlc.arg(only_if_open)::boolean OR last_match_state)
    FOR UPDATE
)
UPDATE alert_events ae SET fanout_payload = NULL
FROM claimed WHERE ae.id = claimed.id
RETURNING claimed.rule_id, claimed.fanout_payload;
