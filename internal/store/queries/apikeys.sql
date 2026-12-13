-- ABOUTME: sqlc queries for API key management.
-- ABOUTME: LookupAPIKey is used in authentication hot-path; does not take orgID.

-- name: CreateAPIKey :one
INSERT INTO api_keys (org_id, created_by_user_id, key_hash, name, role, scope, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: LookupAPIKey :one
-- Used for authentication — checks revocation + expiry. Caller validates org membership.
-- org_suspended lets the caller refuse a key of a suspended org on every route.
SELECT k.*, (o.suspended_at IS NOT NULL)::boolean AS org_suspended
FROM api_keys k
JOIN organizations o ON o.id = k.org_id
WHERE k.key_hash = $1
  AND k.revoked_at IS NULL
  AND (k.expires_at IS NULL OR k.expires_at > now())
LIMIT 1;

-- name: ListOrgAPIKeys :many
SELECT id, name, role, scope, expires_at, last_used_at, created_at, revoked_at
FROM api_keys
WHERE org_id = $1
ORDER BY created_at DESC;

-- name: RevokeAPIKey :exec
UPDATE api_keys SET revoked_at = now()
WHERE id = $1 AND org_id = $2;

-- name: GetOrgAPIKey :one
SELECT id, org_id, created_by_user_id, key_hash, name, role, expires_at, last_used_at, created_at, revoked_at, scope
FROM api_keys WHERE id = $1 AND org_id = $2 LIMIT 1;

-- name: LookupAPIKeyByHash :one
-- Returns the key matching the hash regardless of revocation/expiry status.
-- Used to detect revoked-key usage for security event logging.
SELECT * FROM api_keys
WHERE key_hash = $1
LIMIT 1;

-- name: UpdateAPIKeyLastUsed :exec
UPDATE api_keys SET last_used_at = now() WHERE id = $1;
