-- ABOUTME: sqlc queries for the notification_deliveries delivery job queue.
-- ABOUTME: Claim uses FOR UPDATE SKIP LOCKED and closes the alert batch; debounce uses ON CONFLICT partial index.

-- name: ClaimPendingDeliveries :many
-- claimed_at is the claim's token: MarkDeliveriesProcessing writes it to
-- last_attempted_at, and the worker's writes under the claim match on it, so a
-- claim taken again after a stuck reset is told apart. A suspended org's deliveries are
-- left pending, and sent once the org is unsuspended. The org check is a subquery, not a
-- join, so FOR UPDATE locks only the delivery rows.
SELECT id, org_id, rule_id, channel_id, kind, report_id, attempt_count, payload,
       recipients_accepted, recipients_refused, now()::timestamptz AS claimed_at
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
-- BeginChunkedDelivery, RecordChunkSent, RecordEmailRecipients and RenewDeliveryClaim: the
-- row is updated only while it is processing under the claim that set
-- last_attempted_at = claimed_at. No row updated means another worker has claimed the
-- delivery since. A failure recorded by an earlier try of an email is cleared: on an email
-- that succeeded, last_error says which recipients did not get it (ExhaustDelivery).
UPDATE notification_deliveries
SET status = 'succeeded', delivered_at = now(), updated_at = now(),
    last_error         = CASE WHEN cardinality(recipients_accepted) = 0 THEN last_error END,
    last_error_for_org = CASE WHEN cardinality(recipients_accepted) = 0 THEN last_error_for_org END
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: RetryDelivery :execrows
-- Sets status back to pending with incremented attempt_count and backoff send_after.
-- The row stays a closed batch: newly matched CVEs go to the open batch instead.
-- Chunk progress is kept, so the retry resumes at the first unsent chunk, and so are an
-- email's recipient answers, so the retry goes only to recipients without one.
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
-- No further attempt will be made. The delivery has failed, unless it is an email that
-- reached at least one recipient: that one has succeeded, and the recorded failure says who
-- did not get it. So a failed delivery, which a replay sends again, has reached nobody.
-- Fenced on the worker's claim (see CompleteDelivery).
UPDATE notification_deliveries
SET status        = CASE WHEN cardinality(recipients_accepted) = 0 THEN 'failed' ELSE 'succeeded' END,
    delivered_at  = CASE WHEN cardinality(recipients_accepted) = 0 THEN delivered_at ELSE now() END,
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

-- name: RecordEmailRecipients :execrows
-- Adds the recipients the mail server answered for in one attempt: those it took the
-- message for and those it refused for good. Fenced on the worker's claim (see
-- CompleteDelivery).
UPDATE notification_deliveries
SET recipients_accepted = recipients_accepted || sqlc.arg(accepted)::text[],
    recipients_refused  = recipients_refused || sqlc.arg(refused)::text[],
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND status = 'processing' AND last_attempted_at = sqlc.arg(claimed_at)::timestamptz;

-- name: RenewDeliveryClaim :execrows
-- Confirms the claim still owns the delivery right before a chunk or an email is sent, and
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
-- Recovery scan: open alert events whose fan-out is owed (fanout_payload not null) and
-- that fired before bound, in (last_fired_at, id) order after the cursor. The partial
-- index alert_events_fanout_pending_idx holds exactly the owed payloads of open events.
-- Deliveries are not part of the condition: a fan-out claims the payload in the
-- transaction that writes its deliveries, so a null payload is the record that it ran.
-- A suspended org's events are skipped, and recovered once the org is unsuspended.
SELECT ae.org_id, ae.id, ae.last_fired_at
FROM alert_events ae
WHERE ae.fanout_payload IS NOT NULL
  AND ae.last_match_state
  AND ae.last_fired_at < sqlc.arg(bound)::timestamptz
  AND (ae.last_fired_at, ae.id) > (sqlc.arg(cursor_time)::timestamptz, sqlc.arg(cursor_id)::uuid)
  AND NOT EXISTS (SELECT 1 FROM organizations o
                  WHERE o.id = ae.org_id AND o.suspended_at IS NOT NULL)
ORDER BY ae.last_fired_at, ae.id
LIMIT sqlc.arg(row_limit);

-- name: AlertRecoveryBound :one
-- The newest fire time recovery reads: an event that fired more recently may still have
-- its own fan-out running.
SELECT (now() - interval '5 minutes')::timestamptz;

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

-- name: ReplayDelivery :execrows
-- A replay sends every chunk again, and an email to every recipient that did not get it.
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
WHERE id = $1 AND org_id = $2
  AND status IN ('failed', 'cancelled');
