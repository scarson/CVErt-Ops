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

-- name: UpdateScheduledReport :one
-- A null next_run_at keeps the stored one, which a digest run may have advanced since
-- the caller read the report. It keeps the stored schedule too (scheduled_time,
-- timezone, frequency, weekday), which another update may have changed since then, so
-- that next_run_at always belongs to the schedule beside it.
UPDATE scheduled_reports
SET name               = @name,
    scheduled_time     = CASE WHEN sqlc.narg('next_run_at')::timestamptz IS NULL
                              THEN scheduled_time ELSE @scheduled_time END,
    timezone           = CASE WHEN sqlc.narg('next_run_at')::timestamptz IS NULL
                              THEN timezone ELSE @timezone END,
    frequency          = CASE WHEN sqlc.narg('next_run_at')::timestamptz IS NULL
                              THEN frequency ELSE @frequency END,
    weekday            = CASE WHEN sqlc.narg('next_run_at')::timestamptz IS NULL
                              THEN weekday ELSE sqlc.narg('weekday')::text END,
    next_run_at        = COALESCE(sqlc.narg('next_run_at')::timestamptz, next_run_at),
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

-- name: ClaimDueReport :one
-- Digest runner: claim the earliest due report that is not in skip_ids and not
-- held by another run. The row lock lasts until the caller's transaction ends.
SELECT * FROM scheduled_reports
WHERE status = 'active'
  AND next_run_at <= now()
  AND deleted_at IS NULL
  AND id <> ALL(@skip_ids::uuid[])
ORDER BY next_run_at
LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: AdvanceReport :exec
-- After a digest run: update last_run_at, next_run_at, and the sent CVE
-- versions the next run's re-scan window must leave out.
UPDATE scheduled_reports
SET last_run_at      = $2,
    next_run_at      = $3,
    rescan_sent_cves = $4,
    updated_at       = now()
WHERE id = $1;

-- name: GetAlertRuleName :one
-- Lightweight lookup for template rendering.
SELECT name FROM alert_rules WHERE id = $1 LIMIT 1;

-- name: GetScheduledReportName :one
-- Lightweight lookup for template rendering.
SELECT name FROM scheduled_reports WHERE id = $1 LIMIT 1;
