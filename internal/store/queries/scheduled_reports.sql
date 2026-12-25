-- ABOUTME: sqlc queries for scheduled_reports digest configuration CRUD.
-- ABOUTME: Runner ops (claim, advance) use bypass-RLS. API ops use org-scoped tx.

-- name: CreateScheduledReport :one
-- A null frequency is daily, the column's default.
INSERT INTO scheduled_reports (
    org_id, name, scheduled_time, timezone, next_run_at,
    severity_threshold, watchlist_ids, send_on_empty, ai_summary, status,
    frequency, weekday
)
VALUES (
    @org_id, @name, @scheduled_time, @timezone, @next_run_at,
    @severity_threshold, @watchlist_ids, @send_on_empty, @ai_summary, @status,
    COALESCE(sqlc.narg('frequency')::text, 'daily'), @weekday
)
RETURNING *;

-- name: GetScheduledReport :one
SELECT * FROM scheduled_reports
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
LIMIT 1;

-- name: ListScheduledReports :many
SELECT * FROM scheduled_reports
WHERE org_id = $1 AND deleted_at IS NULL
ORDER BY created_at DESC, id DESC;

-- name: GetScheduledReportForUpdate :one
-- Locks the report for an edit computed from the values read, against other edits and
-- digest runs. Unlike FOR UPDATE, this lock does not block the foreign-key checks of the
-- tables that refer to the report.
SELECT * FROM scheduled_reports
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
FOR NO KEY UPDATE;

-- name: UpdateScheduledReport :one
UPDATE scheduled_reports
SET name               = @name,
    scheduled_time     = @scheduled_time,
    timezone           = @timezone,
    frequency          = @frequency,
    weekday            = @weekday,
    next_run_at        = @next_run_at,
    severity_threshold = @severity_threshold,
    watchlist_ids      = @watchlist_ids,
    send_on_empty      = @send_on_empty,
    ai_summary         = @ai_summary,
    status             = @status,
    updated_at         = now()
WHERE id = @id AND org_id = @org_id AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteScheduledReport :exec
UPDATE scheduled_reports
SET deleted_at = now(), updated_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: NextDueReport :one
-- Digest runner: the earliest due report that is not in skip_ids. It takes no lock. A report
-- in waiting_ids is passed over only while its updated_at is the one at the same position of
-- waiting_updated_at. One changed since comes after every other due report, so that changing
-- failing reports again and again holds up no other report.
SELECT * FROM scheduled_reports
WHERE status = 'active'
  AND next_run_at <= now()
  AND deleted_at IS NULL
  AND id <> ALL(@skip_ids::uuid[])
  AND updated_at IS DISTINCT FROM
      (@waiting_updated_at::timestamptz[])[array_position(@waiting_ids::uuid[], id)]
ORDER BY id = ANY(@waiting_ids::uuid[]), next_run_at
LIMIT 1;

-- name: TryLockDigestRun :one
-- Takes the report's digest run lock until the transaction ends, or returns false if
-- another run holds it. Only digest runs take it, so nothing else waits for it.
SELECT pg_try_advisory_xact_lock(1145525076, hashtext(sqlc.arg(report_id)::uuid::text));

-- name: ClaimDueReport :one
-- Digest runner: reads and locks the report, if it is still due, for the end of a run. The
-- row lock lasts until the transaction ends.
SELECT * FROM scheduled_reports
WHERE id = $1
  AND status = 'active'
  AND next_run_at <= now()
  AND deleted_at IS NULL
FOR UPDATE;

-- name: AdvanceReport :exec
-- After a digest run: update last_run_at, next_run_at, and the sent CVE
-- versions the next run's re-scan window must leave out, and clear the last failure.
UPDATE scheduled_reports
SET last_run_at        = $2,
    next_run_at        = $3,
    rescan_sent_cves   = $4,
    last_failure_at    = NULL,
    last_failure_cause = NULL,
    updated_at         = now()
WHERE id = $1;

-- name: RecordDigestFailure :exec
-- After a failed digest run. It records nothing when the report was changed, deleted or run
-- by another worker since the failed run read it, and leaves updated_at, which tells that.
UPDATE scheduled_reports
SET last_failure_at    = now(),
    last_failure_cause = @cause::text
WHERE id = @id AND org_id = @org_id AND updated_at = @updated_at;

-- name: GetAlertRuleName :one
-- Lightweight lookup for template rendering.
SELECT name FROM alert_rules WHERE id = $1 LIMIT 1;

-- name: GetScheduledReportName :one
-- Lightweight lookup for template rendering.
SELECT name FROM scheduled_reports WHERE id = $1 LIMIT 1;
