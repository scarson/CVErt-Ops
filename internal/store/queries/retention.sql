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

-- name: CleanupAlertEvents :execrows
-- An event's age counts from its most recent fire. last_fired_at is never earlier than
-- first_fired_at, so the bound on first_fired_at lets this scan use that column's index.
-- The CTE locks the rows it picks and skips rows another transaction holds, so retention
-- waits on no writer's row lock. A row a writer holds is skipped by this batch rather
-- than waited on: the retention runner repeats batches and runs, so a row that is still
-- expired is deleted later. A row reopened and committed after this statement's snapshot
-- is re-read when the CTE locks it, fails the age test on its new version, and is left
-- out of doomed. An open event whose fan-out is owed is kept, and FOR UPDATE re-checks
-- this on the newest version, so an event reopened with a payload after the snapshot is
-- kept too.
WITH doomed AS (
    SELECT id FROM alert_events
    WHERE org_id = ANY(@org_ids::uuid[])
      AND first_fired_at < @cutoff::timestamptz
      AND last_fired_at < @cutoff::timestamptz
      AND (fanout_payload IS NULL OR NOT last_match_state)
    ORDER BY first_fired_at LIMIT @batch_size::int
    FOR UPDATE SKIP LOCKED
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
