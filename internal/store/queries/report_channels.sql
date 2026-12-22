-- ABOUTME: sqlc queries for scheduled report ↔ notification channel M:M bindings.
-- ABOUTME: Hard-delete join table; mirrors alert_rule_channels pattern.

-- name: BindChannelToReport :exec
INSERT INTO report_channels (report_id, channel_id, org_id)
VALUES ($1, $2, $3)
ON CONFLICT (report_id, channel_id) DO NOTHING;

-- name: UnbindChannelFromReport :exec
DELETE FROM report_channels
WHERE report_id = $1 AND channel_id = $2 AND org_id = $3;

-- name: ListChannelsForReport :many
-- Returns the report's bound, not-deleted channels, oldest binding first. The binding's
-- foreign key names the channel by ID alone, so the join also requires the channel to
-- belong to the binding's org, as the join of ListActiveChannelsForDigest does.
-- The columns are those of GetNotificationChannel, so the rows convert to its type.
SELECT nc.id, nc.org_id, nc.name, nc.type, nc.config, nc.deleted_at, nc.created_at, nc.updated_at,
    (nc.signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM report_channels rc
JOIN notification_channels nc ON nc.id = rc.channel_id AND nc.org_id = rc.org_id
WHERE rc.report_id = $1 AND rc.org_id = $2
  AND nc.deleted_at IS NULL
ORDER BY rc.created_at;

-- name: ListActiveChannelsForDigest :many
-- Used by digest runner: fetches the channels of the report's org to create delivery
-- rows for. Signing secrets are not selected. The delivery worker reads them when it sends.
SELECT nc.id, nc.type, nc.config
FROM report_channels rc
JOIN notification_channels nc ON nc.id = rc.channel_id AND nc.org_id = rc.org_id
WHERE rc.report_id = $1 AND rc.org_id = $2
  AND nc.deleted_at IS NULL;

-- name: ReportChannelBindingExists :one
SELECT EXISTS(
    SELECT 1 FROM report_channels
    WHERE report_id = $1 AND channel_id = $2 AND org_id = $3
) AS binding_exists;

-- name: ChannelHasActiveBoundReports :one
-- Pre-flight check before channel soft-delete.
SELECT EXISTS(
    SELECT 1
    FROM report_channels rc
    JOIN scheduled_reports sr ON sr.id = rc.report_id
    WHERE rc.channel_id = $1
      AND sr.org_id = $2
      AND sr.status = 'active'
      AND sr.deleted_at IS NULL
) AS has_active_reports;
