-- ABOUTME: sqlc queries for email verification token operations.
-- ABOUTME: Used by store/email_verification.go — global table, no RLS.

-- name: CreateEmailVerificationToken :exec
INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
VALUES ($1, $2, $3);

-- name: GetEmailVerificationTokenByHash :one
SELECT id, user_id, expires_at, used_at, created_at
FROM email_verification_tokens
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now();

-- name: MarkEmailVerificationTokenUsed :exec
UPDATE email_verification_tokens SET used_at = now() WHERE id = $1;

-- name: SetEmailVerified :exec
UPDATE users SET email_verified = true WHERE id = $1;

-- name: ListRecentEmailVerificationTokenTimes :many
-- When each token of the user was created after @since, used and expired ones included.
SELECT created_at FROM email_verification_tokens
WHERE user_id = @user_id AND created_at > @since
ORDER BY created_at DESC;
