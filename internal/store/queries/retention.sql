-- ABOUTME: Bounded-batch DELETE queries for data retention cleanup (§21).
-- ABOUTME: Each query deletes up to batch_size rows older than cutoff per call.

-- name: CleanupCveRawPayloads :execrows
WITH doomed AS (
    SELECT id FROM cve_raw_payloads
    WHERE ingested_at < @cutoff::timestamptz
    ORDER BY ingested_at LIMIT @batch_size::int
)
DELETE FROM cve_raw_payloads p USING doomed WHERE p.id = doomed.id;

-- name: CleanupFeedFetchLog :execrows
WITH doomed AS (
    SELECT id FROM feed_fetch_log
    WHERE started_at < @cutoff::timestamptz
    ORDER BY started_at LIMIT @batch_size::int
)
DELETE FROM feed_fetch_log f USING doomed WHERE f.id = doomed.id;

-- name: CleanupAlertRuleRuns :execrows
-- A run's age counts from its start, whatever its status: a job may run for 10 minutes, so
-- a run still marked running after a day belongs to a process that stopped, or its outcome
-- could not be written. started_at never changes, so no concurrent write can make an expired
-- run young again between the read and the delete.
-- The SELECT around the batch size hides its value from the planner. The planner expects
-- the table's row-level security policy to let 1 in 200 rows through, so with the value it
-- can take all expired runs for less than a batch, and reads and sorts every one of them
-- for each batch. Without the value it plans to return a tenth of the runs, and reads them
-- in index order up to the limit.
WITH doomed AS (
    SELECT id FROM alert_rule_runs
    WHERE started_at < @cutoff::timestamptz
    ORDER BY started_at LIMIT (SELECT @batch_size::int)
)
DELETE FROM alert_rule_runs r USING doomed WHERE r.id = doomed.id;

-- name: CleanupResolvedAlertEvents :execrows
-- A resolved event's age counts from its resolution, whatever payload is left on it. An
-- open event has no resolved_at, so it is not deleted here, however long ago it fired.
-- The CTE locks the rows it picks and skips rows another transaction holds, so retention
-- waits on no writer's row lock. A row a writer holds is skipped by this batch rather
-- than waited on: the retention runner repeats batches and runs, so a row that is still
-- expired is deleted later. A row reopened and committed after this statement's snapshot
-- is re-read when the CTE locks it, fails the age test on its new version, and is left
-- out of doomed.
WITH doomed AS (
    SELECT id FROM alert_events
    WHERE org_id = ANY(@org_ids::uuid[]) AND resolved_at < @cutoff::timestamptz
    ORDER BY resolved_at LIMIT (SELECT @batch_size::int)
    FOR UPDATE SKIP LOCKED
)
DELETE FROM alert_events ae USING doomed WHERE ae.id = doomed.id;

-- name: CleanupUnresolvableAlertEvents :execrows
-- Deletes open events that no evaluation will resolve and that say nothing more about
-- their rule and CVE, once both the last fire and the end of the evaluation are past the
-- cutoff. There are three kinds:
--   - The rule is deleted, or neither active nor activating. A rule that becomes active
--     again scans the whole corpus first and records its matches without alerts, so it
--     does not need the events.
--   - The CVE is not in cves, so nothing evaluates its ID.
--   - The rule has another open event for the CVE at the CVE's current material_hash. That
--     one keeps the rule from firing again and brings the resolution. If that event is
--     suppressed and this one was delivered, this one stays: ResolveAlertEvent sends a
--     resolution only when it closes an event that is not suppressed.
-- An event whose fan-out is owed is kept until it is fanned out. The CTE locks the event
-- and its rule and skips a pair with a row that another transaction holds, so it never
-- waits. The conditions on both rows are checked again on their newest versions, so an
-- event reopened with a payload, or a rule activated, after the snapshot is left out. The
-- share lock keeps the rule from being activated before the delete commits.
WITH doomed AS (
    SELECT ae.id FROM alert_events ae
    JOIN alert_rules r ON r.id = ae.rule_id AND r.org_id = ae.org_id
    WHERE ae.org_id = ANY(@org_ids::uuid[])
      AND ae.last_match_state AND ae.last_fired_at < @cutoff::timestamptz
      AND ae.fanout_payload IS NULL
      AND (((r.deleted_at IS NOT NULL OR r.status NOT IN ('active', 'activating'))
             AND COALESCE(r.deleted_at, r.updated_at) < @cutoff::timestamptz)
           OR NOT EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = ae.cve_id)
           OR EXISTS (SELECT 1 FROM cves c
                      JOIN alert_events current_event
                        ON current_event.org_id = ae.org_id AND current_event.rule_id = ae.rule_id
                       AND current_event.cve_id = c.cve_id AND current_event.material_hash = c.material_hash
                       AND current_event.last_match_state
                       AND (ae.suppress_delivery OR NOT current_event.suppress_delivery)
                      WHERE c.cve_id = ae.cve_id AND c.material_hash <> ae.material_hash))
    LIMIT (SELECT @batch_size::int)
    FOR UPDATE OF ae SKIP LOCKED
    FOR SHARE OF r SKIP LOCKED
)
DELETE FROM alert_events ae USING doomed WHERE ae.id = doomed.id;

-- name: CleanupNotificationDeliveries :execrows
-- Pending and processing deliveries are still to be sent (a suspended org's are held
-- pending until it is unsuspended), so only finished ones are deleted. The DELETE checks
-- the status again: a row retried to pending after the CTE read it is re-read once its
-- lock is released, and kept.
WITH doomed AS (
    SELECT id FROM notification_deliveries
    WHERE org_id = ANY(@org_ids::uuid[]) AND created_at < @cutoff::timestamptz
      AND status NOT IN ('pending', 'processing')
    ORDER BY created_at LIMIT @batch_size::int
)
DELETE FROM notification_deliveries nd USING doomed
WHERE nd.id = doomed.id AND nd.status NOT IN ('pending', 'processing');

-- name: CleanupJobQueue :execrows
WITH doomed AS (
    SELECT id FROM job_queue
    WHERE status IN ('succeeded', 'dead') AND finished_at < @cutoff::timestamptz
    ORDER BY finished_at LIMIT @batch_size::int
)
DELETE FROM job_queue jq USING doomed WHERE jq.id = doomed.id;

-- name: CleanupRefreshTokens :execrows
WITH doomed AS (
    SELECT jti FROM refresh_tokens
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
)
DELETE FROM refresh_tokens rt USING doomed WHERE rt.jti = doomed.jti;

-- name: CleanupDBSCChallenges :execrows
WITH doomed AS (
    SELECT challenge_hash FROM dbsc_challenges
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
)
DELETE FROM dbsc_challenges c USING doomed WHERE c.challenge_hash = doomed.challenge_hash;

-- name: CleanupBrowserSessions :execrows
-- A session counts from when it ended or, never ended, from when it went idle. A session
-- with a refresh token expiring at or after the cutoff is kept. Deleting a session
-- deletes its challenges and refresh tokens (ON DELETE CASCADE).
WITH doomed AS (
    SELECT id FROM browser_sessions
    WHERE COALESCE(ended_at, idle_expires_at) < @cutoff::timestamptz
      AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.session_id = browser_sessions.id AND rt.expires_at >= @cutoff::timestamptz)
    ORDER BY COALESCE(ended_at, idle_expires_at) LIMIT @batch_size::int
)
DELETE FROM browser_sessions s USING doomed WHERE s.id = doomed.id;

-- name: CleanupAIRequestLog :execrows
WITH doomed AS (
    SELECT id FROM ai_request_log
    WHERE created_at < @cutoff::timestamptz
    ORDER BY created_at LIMIT @batch_size::int
)
DELETE FROM ai_request_log arl USING doomed WHERE arl.id = doomed.id;

-- name: CleanupAICache :execrows
WITH doomed AS (
    SELECT id FROM ai_cache
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
)
DELETE FROM ai_cache ac USING doomed WHERE ac.id = doomed.id;

-- name: CleanupAIUsageCounters :execrows
WITH doomed AS (
    SELECT org_id, feature, date FROM ai_usage_counters
    WHERE date < @cutoff::date
    ORDER BY date LIMIT @batch_size::int
)
DELETE FROM ai_usage_counters auc
USING doomed
WHERE auc.org_id = doomed.org_id AND auc.feature = doomed.feature AND auc.date = doomed.date;

-- name: CleanupSecurityEvents :execrows
WITH doomed AS (
    SELECT id FROM security_events
    WHERE created_at < @cutoff::timestamptz
    ORDER BY created_at LIMIT @batch_size::int
)
DELETE FROM security_events se USING doomed WHERE se.id = doomed.id;

-- name: CleanupAuditLog :execrows
WITH doomed AS (
    SELECT id FROM audit_log
    WHERE org_id = ANY(@org_ids::uuid[]) AND created_at < @cutoff::timestamptz
    ORDER BY created_at LIMIT @batch_size::int
)
DELETE FROM audit_log al USING doomed WHERE al.id = doomed.id;

-- name: CleanupWatchlistItems :execrows
WITH doomed AS (
    SELECT id FROM watchlist_items
    WHERE deleted_at < @cutoff::timestamptz
    ORDER BY deleted_at LIMIT @batch_size::int
)
DELETE FROM watchlist_items wi USING doomed WHERE wi.id = doomed.id;

-- name: CleanupPasswordResetTokens :execrows
-- Rows another transaction has locked are left for a later batch: a password change marks
-- all of a user's unused tokens used, and two statements that each lock several rows can
-- deadlock.
WITH doomed AS (
    SELECT id FROM password_reset_tokens
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
    FOR UPDATE SKIP LOCKED
)
DELETE FROM password_reset_tokens t USING doomed WHERE t.id = doomed.id;

-- name: CleanupEmailVerificationTokens :execrows
WITH doomed AS (
    SELECT id FROM email_verification_tokens
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
    FOR UPDATE SKIP LOCKED
)
DELETE FROM email_verification_tokens t USING doomed WHERE t.id = doomed.id;

-- name: CleanupOrgInvitations :execrows
-- An invitation's age counts from its acceptance or, never accepted, from its expiry. The
-- lock keeps an acceptance from changing the age between the read and the delete.
WITH doomed AS (
    SELECT id FROM org_invitations
    WHERE COALESCE(accepted_at, expires_at) < @cutoff::timestamptz
    ORDER BY COALESCE(accepted_at, expires_at) LIMIT @batch_size::int
    FOR UPDATE SKIP LOCKED
)
DELETE FROM org_invitations i USING doomed WHERE i.id = doomed.id;

-- name: CleanupInvitationMails :execrows
-- The SELECT around the batch size is explained at CleanupAlertRuleRuns.
WITH doomed AS (
    SELECT id FROM invitation_mails
    WHERE created_at < @cutoff::timestamptz
    ORDER BY created_at LIMIT (SELECT @batch_size::int)
)
DELETE FROM invitation_mails m USING doomed WHERE m.id = doomed.id;
