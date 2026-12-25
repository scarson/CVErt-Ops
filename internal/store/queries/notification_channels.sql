-- ABOUTME: sqlc queries for notification channel CRUD.
-- ABOUTME: Encrypted signing secrets are excluded from most queries; use GetNotificationChannelForDelivery.

-- name: CreateNotificationChannel :one
-- The caller supplies the ID: the signing secret's ciphertext is bound to it.
INSERT INTO notification_channels (id, org_id, name, type, config, signing_secret_enc)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, org_id, name, type, config, deleted_at, created_at, updated_at,
    (signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret;

-- name: GetNotificationChannel :one
-- The queries that return a channel for the API select the same columns, so their rows
-- convert to one type. has_secondary_secret says that a previous signing secret is still
-- in use. The ciphertext itself is not selected.
SELECT id, org_id, name, type, config, deleted_at, created_at, updated_at,
    (signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM notification_channels
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
LIMIT 1;

-- name: GetNotificationChannelForDelivery :one
-- Includes the encrypted signing secrets — used by delivery worker only; never exposed via API.
SELECT id, org_id, type, config, signing_secret_enc, signing_secret_secondary_enc
FROM notification_channels
WHERE id = $1 AND deleted_at IS NULL
LIMIT 1;

-- name: GetNotificationChannelWithSecrets :one
-- The same columns as GetNotificationChannelForDelivery, for one org: the channel
-- test endpoint signs a test request with them. The secrets never leave the server.
SELECT id, org_id, type, config, signing_secret_enc, signing_secret_secondary_enc
FROM notification_channels
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
LIMIT 1;

-- name: ListNotificationChannels :many
SELECT id, org_id, name, type, config, deleted_at, created_at, updated_at,
    (signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM notification_channels
WHERE org_id = $1 AND deleted_at IS NULL
ORDER BY created_at DESC, id DESC;

-- name: GetNotificationChannelForUpdate :one
-- Locks the channel for an edit computed from the values read. Unlike FOR UPDATE, this
-- does not hold up a delivery or binding that references the channel.
SELECT id, org_id, name, type, config, deleted_at, created_at, updated_at,
    (signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret
FROM notification_channels
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
FOR NO KEY UPDATE;

-- name: UpdateNotificationChannel :one
-- Full replacement of mutable fields, computed from the row that
-- GetNotificationChannelForUpdate locked.
UPDATE notification_channels
SET name       = $3,
    config     = $4,
    updated_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
RETURNING id, org_id, name, type, config, deleted_at, created_at, updated_at,
    (signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret;

-- name: SoftDeleteNotificationChannel :exec
UPDATE notification_channels
SET deleted_at = now(), updated_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: RotateSigningSecret :execrows
-- Atomically moves primary → secondary, sets new primary. The ciphertexts move
-- unchanged: their associated data names the channel, not the slot.
UPDATE notification_channels
SET signing_secret_secondary_enc = signing_secret_enc,
    signing_secret_enc           = $3,
    updated_at                   = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: ClearSecondarySecret :execrows
UPDATE notification_channels
SET signing_secret_secondary_enc = NULL, updated_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
  AND signing_secret_secondary_enc IS NOT NULL;

-- name: ListActiveChannelBindings :many
-- The names of what keeps a channel from being deleted: the active alert rules (not
-- draft, disabled or deleted) and active reports of the org bound to it. Rules come
-- before reports, each in name order.
SELECT 'rule'::text AS kind, ar.name, ar.id
FROM alert_rule_channels arc
JOIN alert_rules ar ON ar.id = arc.rule_id
WHERE arc.channel_id = sqlc.arg(channel_id)
  AND ar.org_id = sqlc.arg(org_id)
  AND ar.status NOT IN ('draft', 'disabled', 'deleted')
  AND ar.deleted_at IS NULL
UNION ALL
SELECT 'report'::text AS kind, sr.name, sr.id
FROM report_channels rc
JOIN scheduled_reports sr ON sr.id = rc.report_id
WHERE rc.channel_id = sqlc.arg(channel_id)
  AND sr.org_id = sqlc.arg(org_id)
  AND sr.status = 'active'
  AND sr.deleted_at IS NULL
ORDER BY kind DESC, name, id;
