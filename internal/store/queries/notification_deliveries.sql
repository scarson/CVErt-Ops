-- ABOUTME: sqlc queries for the notification_deliveries delivery job queue.
-- ABOUTME: Claim uses FOR UPDATE SKIP LOCKED and closes the alert batch; debounce uses ON CONFLICT partial index.

-- name: ClaimPendingDeliveries :many
-- claimed_at is the claim's token: MarkDeliveriesProcessing writes it to
-- last_attempted_at, and the worker's writes under the claim match on it, so a
-- claim taken again after a stuck reset is told apart. A suspended org's deliveries are
-- left pending, and sent once the org is unsuspended. The org check is a subquery, not a
-- join, so FOR UPDATE locks only the delivery rows.
SELECT id, org_id, rule_id, channel_id, kind, report_id, attempt_count, payload,
       now()::timestamptz AS claimed_at
FROM notification_deliveries
WHERE status = 'pending' AND send_after <= now()
  AND NOT EXISTS (SELECT 1 FROM organizations o
                  WHERE o.id = notification_deliveries.org_id AND o.suspended_at IS NOT NULL)
ORDER BY send_after
LIMIT $1
FOR UPDATE SKIP LOCKED;

-- name: MarkDeliveriesProcessing :exec
-- claimed_at is the value ClaimPendingDeliveries returned for these rows.
UPDATE notification_deliveries
SET status = 'processing', batch_open = false,
    last_attempted_at = sqlc.arg(claimed_at)::timestamptz, updated_at = now()
WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: CompleteDelivery :execrows
-- Fenced on the worker's claim, as are RetryDelivery, ExhaustDelivery, ReleaseDelivery,
-- BeginChunkedDelivery, RecordChunkSent and RenewDeliveryClaim: the row is updated only while it is
-- processing under the claim that set last_attempted_at = claimed_at. No row updated
-- means another worker has claimed the delivery since.
UPDATE notification_deliveries
SET status = 'succeeded', delivered_at = now(), updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: RetryDelivery :execrows
-- Sets status back to pending with incremented attempt_count and backoff send_after.
-- The row stays a closed batch: newly matched CVEs go to the open batch instead.
-- Chunk progress is kept, so the retry resumes at the first unsent chunk.
-- Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET status        = 'pending',
    batch_open    = false,
    attempt_count = attempt_count + 1,
    send_after    = now() + (sqlc.arg(backoff_seconds)::integer * interval '1 second'),
    last_error    = sqlc.narg(last_error),
    last_error_for_org = sqlc.narg(last_error_for_org),
    updated_at    = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: ExhaustDelivery :execrows
-- Max attempts reached — move to permanent failure.
-- Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET status        = 'failed',
    attempt_count = attempt_count + 1,
    last_error    = sqlc.narg(last_error),
    last_error_for_org = sqlc.narg(last_error_for_org),
    updated_at    = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: ReleaseDelivery :execrows
-- Returns a delivery to pending, due after delay_seconds, without counting an attempt
-- or changing the recorded error: the worker did not attempt it (the org had no free
-- delivery slot) or stopped a chunked delivery at its time budget with chunks left.
-- Chunk progress is kept, so the next claim resumes at the first unsent chunk. The row
-- stays a closed batch. Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET status     = 'pending',
    batch_open = false,
    send_after = now() + (sqlc.arg(delay_seconds)::integer * interval '1 second'),
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: BeginChunkedDelivery :one
-- Records the destination a chunked delivery is about to send to and returns the
-- number of chunks already sent there. Progress counted for another destination
-- does not apply, so it restarts at 0. Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET chunks_sent = CASE WHEN chunks_destination IS NOT DISTINCT FROM sqlc.arg(destination)::text
                       THEN chunks_sent ELSE 0 END,
    chunks_destination = sqlc.arg(destination)::text,
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz
RETURNING chunks_sent;

-- name: RecordChunkSent :execrows
-- Records chunk number sent (counted from 1) as accepted. The chunk must follow the last one recorded
-- for the same destination. updated_at is refreshed so a long chunked delivery is
-- not reset as stuck. Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET chunks_sent = sqlc.arg(sent)::integer, updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz
  AND chunks_destination = sqlc.arg(destination)::text
  AND chunks_sent = sqlc.arg(sent)::integer - 1;

-- name: RenewDeliveryClaim :execrows
-- Confirms the claim still owns the delivery right before a chunk is sent, and
-- refreshes updated_at so stuck-delivery recovery measures from the send. Fenced on
-- the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: ResetStuckDeliveries :exec
-- Recovery: reset processing rows that haven't been updated in $1 seconds.
UPDATE notification_deliveries
SET status = 'pending', batch_open = false, send_after = now(), updated_at = now()
WHERE status = 'processing'
  AND updated_at < now() - ($1 * interval '1 second');

-- name: OrphanedAlertEvents :many
-- Recovery scan: alert_events with no corresponding delivery rows, left when the
-- fan-out after the event's transaction was lost. A delivery in any status shows the
-- fan-out ran: a failed or cancelled one is re-sent only by replay or admin retry, so
-- recovery must not fan the event out again.
SELECT ae.org_id, ae.rule_id, ae.cve_id
FROM alert_events ae
WHERE ae.suppress_delivery = false
  AND ae.last_match_state  = true
  AND ae.last_fired_at < now() - interval '5 minutes'
  -- A suspended org's deliveries are held pending, so fanning its events out again
  -- would append them to a held open batch on every pass. Recovery resumes on unsuspend.
  AND NOT EXISTS (SELECT 1 FROM organizations o
                  WHERE o.id = ae.org_id AND o.suspended_at IS NOT NULL)
  -- Recovery builds its payload from the CVE's current row, so an event the CVE has
  -- since fired past (a newer material hash, fanned out by its own event or recorded
  -- with delivery suppressed) is not recovered.
  AND NOT EXISTS (SELECT 1 FROM alert_events newer
                  WHERE newer.org_id = ae.org_id AND newer.rule_id = ae.rule_id
                    AND newer.cve_id = ae.cve_id AND newer.last_fired_at > ae.last_fired_at)
  AND NOT EXISTS (
      SELECT 1
      FROM notification_deliveries nd
      WHERE nd.rule_id  = ae.rule_id
        AND nd.org_id   = ae.org_id
        AND nd.kind     = 'alert'
        AND nd.status   IN ('pending', 'processing', 'succeeded', 'failed', 'cancelled')
        AND nd.created_at >= ae.last_fired_at - interval '1 minute'
  )
LIMIT $1;

-- name: ListDeliveries :many
SELECT id, org_id, rule_id, channel_id, kind, report_id, status, attempt_count,
       send_after, last_attempted_at, delivered_at, last_error_for_org, created_at, updated_at
FROM notification_deliveries
WHERE org_id = $1
  AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR rule_id    = $2)
  AND ($3 = '00000000-0000-0000-0000-000000000000'::uuid OR channel_id = $3)
  AND ($4 = ''                                           OR status      = $4)
  AND (created_at < $5 OR (created_at = $5 AND id < $6))
ORDER BY created_at DESC, id DESC
LIMIT $7;

-- name: GetDelivery :one
SELECT id, org_id, rule_id, channel_id, kind, report_id, status, attempt_count, payload,
       send_after, last_attempted_at, delivered_at, last_error_for_org, created_at, updated_at
FROM notification_deliveries
WHERE id = $1 AND org_id = $2
LIMIT 1;

-- name: InsertDigestDelivery :exec
-- Digest runner: insert a digest delivery for a report+channel.
-- Each digest run gets its own row, even while an earlier digest for the same
-- report and channel is still pending.
INSERT INTO notification_deliveries (org_id, report_id, channel_id, kind, payload, send_after)
VALUES ($1, $2, $3, 'digest', $4, now());

-- name: ReplayDelivery :exec
-- A replay sends every chunk again.
UPDATE notification_deliveries
SET status        = 'pending',
    batch_open    = false,
    attempt_count = 0,
    send_after    = now(),
    last_error    = NULL,
    last_error_for_org = NULL,
    chunks_sent   = 0,
    chunks_destination = NULL,
    updated_at    = now()
WHERE id = $1 AND org_id = $2
  AND status IN ('failed', 'cancelled');
