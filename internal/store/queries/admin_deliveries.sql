-- ABOUTME: sqlc queries for site admin delivery management (cross-org).
-- ABOUTME: All queries run via withBypassTx (admin operates across all orgs).

-- name: AdminGetDeliveryByID :one
SELECT id, org_id, rule_id, channel_id, kind, report_id, status, attempt_count,
       send_after, last_attempted_at, delivered_at, last_error, created_at, updated_at
FROM notification_deliveries
WHERE id = $1;

-- name: AdminRetryDelivery :execresult
-- Retry a single delivery: reset to pending only if currently failed.
-- The retry sends every chunk again, and an email to every recipient that did not get it.
UPDATE notification_deliveries
SET status        = 'pending',
    batch_open    = false,
    attempt_count = 0,
    send_after    = now(),
    last_error    = NULL,
    last_error_for_org = NULL,
    chunks_sent   = 0,
    chunks_destination = NULL,
    recipients_refused = '{}',
    updated_at    = now()
WHERE id = $1 AND status IN ('failed');

-- name: AdminBulkRetryFailed :execresult
-- Bulk retry: reset up to $1 failed deliveries back to pending.
-- Each retry sends again as AdminRetryDelivery does. The outer status check matters under READ
-- COMMITTED: a row the subquery read as failed may since have been retried by another
-- request and claimed by a worker, and the update re-reads it; resetting it then would
-- erase the claim and its chunk progress.
UPDATE notification_deliveries
SET status        = 'pending',
    batch_open    = false,
    attempt_count = 0,
    send_after    = now(),
    last_error    = NULL,
    last_error_for_org = NULL,
    chunks_sent   = 0,
    chunks_destination = NULL,
    recipients_refused = '{}',
    updated_at    = now()
WHERE id IN (
    SELECT id FROM notification_deliveries
    WHERE status = 'failed'
    ORDER BY created_at DESC
    LIMIT $1
)
  AND status = 'failed';
