-- ABOUTME: sqlc queries for alert rule ↔ notification channel M:M bindings.
-- ABOUTME: Hard-delete join table; no soft-delete.

-- name: BindChannelToRule :execrows
INSERT INTO alert_rule_channels (rule_id, channel_id, org_id)
VALUES ($1, $2, $3)
ON CONFLICT (rule_id, channel_id) DO NOTHING;

-- name: UnbindChannelFromRule :execrows
DELETE FROM alert_rule_channels
WHERE rule_id = $1 AND channel_id = $2 AND org_id = $3;

-- name: ListChannelsForRule :many
-- Returns the rule's bound, not-deleted channels, oldest binding first. The binding's
-- foreign key names the channel by ID alone, so the join also requires the channel to
-- belong to the binding's org, as the joins of the two queries below do.
-- The columns are those of GetNotificationChannel, so the rows convert to its type.
SELECT nc.id, nc.org_id, nc.name, nc.type, nc.config, nc.deleted_at, nc.created_at, nc.updated_at,
    (nc.signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM alert_rule_channels arc
JOIN notification_channels nc ON nc.id = arc.channel_id AND nc.org_id = arc.org_id
WHERE arc.rule_id = $1 AND arc.org_id = $2
  AND nc.deleted_at IS NULL
ORDER BY arc.created_at;

-- name: ListActiveChannelsForFanout :many
-- Used by resolution fan-out (Dispatcher.FanoutResolution): fetches the channels to
-- create resolution delivery rows for. Alert fan-out lists its recipients with
-- ListFanoutRecipients, in the transaction that claims the event's payload.
-- Signing secrets are not selected. The delivery worker reads them when it sends.
SELECT nc.id, nc.type, nc.config
FROM alert_rule_channels arc
JOIN notification_channels nc ON nc.id = arc.channel_id AND nc.org_id = arc.org_id
WHERE arc.rule_id = $1 AND arc.org_id = $2
  AND nc.deleted_at IS NULL;

-- name: ListFanoutRecipients :many
-- Returns the IDs of the channels an alert fan-out writes deliveries to: the rule's bound,
-- not-deleted channels of the rule's org, ordered by channel ID, the order in which the
-- fan-out takes their batch rows. Joined to the rule, it returns nothing for a deleted
-- rule or one whose status is draft or disabled, the statuses the channel-delete
-- pre-flight treats as inactive (ChannelHasActiveBoundRules). One statement reads the
-- rule's state and its bindings from one snapshot, without locks.
SELECT nc.id FROM alert_rules r
JOIN alert_rule_channels arc ON arc.rule_id = r.id AND arc.org_id = r.org_id
JOIN notification_channels nc ON nc.id = arc.channel_id AND nc.org_id = arc.org_id
WHERE r.id = sqlc.arg(rule_id) AND r.org_id = sqlc.arg(org_id)
  AND r.deleted_at IS NULL AND r.status NOT IN ('draft', 'disabled')
  AND nc.deleted_at IS NULL
ORDER BY nc.id;

-- name: ChannelRuleBindingExists :one
SELECT EXISTS(
    SELECT 1 FROM alert_rule_channels
    WHERE rule_id = $1 AND channel_id = $2 AND org_id = $3
) AS exists;
