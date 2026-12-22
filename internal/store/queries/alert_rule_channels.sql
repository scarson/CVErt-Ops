-- ABOUTME: sqlc queries for alert rule ↔ notification channel M:M bindings.
-- ABOUTME: Hard-delete join table; no soft-delete.

-- name: BindChannelToRule :exec
INSERT INTO alert_rule_channels (rule_id, channel_id, org_id)
VALUES ($1, $2, $3)
ON CONFLICT (rule_id, channel_id) DO NOTHING;

-- name: UnbindChannelFromRule :exec
DELETE FROM alert_rule_channels
WHERE rule_id = $1 AND channel_id = $2 AND org_id = $3;

-- name: ListChannelsForRule :many
-- The columns are those of GetNotificationChannel, so the rows convert to its type.
SELECT nc.id, nc.org_id, nc.name, nc.type, nc.config, nc.deleted_at, nc.created_at, nc.updated_at,
    (nc.signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM alert_rule_channels arc
JOIN notification_channels nc ON nc.id = arc.channel_id
WHERE arc.rule_id = $1 AND arc.org_id = $2
  AND nc.deleted_at IS NULL
ORDER BY arc.created_at;

-- name: ListActiveChannelsForFanout :many
-- Used by Dispatcher.Fanout: fetches the channels to create delivery rows for.
-- Signing secrets are not selected. The delivery worker reads them when it sends.
SELECT nc.id, nc.type, nc.config
FROM alert_rule_channels arc
JOIN notification_channels nc ON nc.id = arc.channel_id
WHERE arc.rule_id = $1 AND arc.org_id = $2
  AND nc.deleted_at IS NULL;

-- name: ChannelRuleBindingExists :one
SELECT EXISTS(
    SELECT 1 FROM alert_rule_channels
    WHERE rule_id = $1 AND channel_id = $2 AND org_id = $3
) AS exists;
