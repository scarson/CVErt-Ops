-- ABOUTME: sqlc queries for email verification token operations.
-- ABOUTME: Used by store/email_verification.go — global table, no RLS.

-- name: CreateEmailVerificationToken :exec
INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
VALUES ($1, $2, $3);

-- name: GetEmailVerificationTokenByHash :one
SELECT id, user_id, expires_at, used_at, created_at
FROM email_verification_tokens
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now();

-- name: ConsumeEmailVerificationToken :one
-- Marks the token used, unless it is used or expired, and returns its user and the user's address.
UPDATE email_verification_tokens SET used_at = now()
FROM users
WHERE email_verification_tokens.token_hash = @token_hash AND email_verification_tokens.used_at IS NULL
  AND email_verification_tokens.expires_at > now() AND users.id = email_verification_tokens.user_id
RETURNING users.id, users.email;

-- name: InvalidateEmailVerificationTokens :exec
-- Marks every unused verification token of the user used, so no outstanding verification link works.
UPDATE email_verification_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL;

-- name: SetEmailVerified :exec
-- Marks the user's address verified if it is @email in any letter case.
UPDATE users SET email_verified = true WHERE id = @id AND lower(email) = lower(@email);

-- name: ListRecentEmailVerificationTokenTimes :many
-- When each token of the user was created after @since, used and expired ones included.
SELECT created_at FROM email_verification_tokens
WHERE user_id = @user_id AND created_at > @since
ORDER BY created_at DESC;
