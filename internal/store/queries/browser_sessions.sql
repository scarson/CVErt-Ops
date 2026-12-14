-- ABOUTME: sqlc queries for browser sessions, the unit a sign-in creates and DBSC binds to a device.
-- ABOUTME: Used by store/browser_session.go. No RLS (browser_sessions is a global table).

-- name: CreateBrowserSession :exec
INSERT INTO browser_sessions (id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
VALUES (@id, @user_id, @token_version, @now, @now, @idle_expires_at);

-- name: LockBrowserSession :one
-- Takes the session row's lock. Every writer that must serialize with the refresh decision takes it first.
SELECT * FROM browser_sessions WHERE id = $1 FOR UPDATE;

-- name: GetBrowserSession :one
SELECT * FROM browser_sessions WHERE id = $1;

-- name: RenewBrowserSession :exec
UPDATE browser_sessions SET last_renewed_at = @now, idle_expires_at = @idle_expires_at WHERE id = @id;

-- name: EndBrowserSession :exec
UPDATE browser_sessions SET ended_at = @now::timestamptz, end_reason = @end_reason::text
WHERE id = @id AND ended_at IS NULL;

-- name: RetireSessionRefreshTokens :execrows
-- Marks every unused token of the session used, each naming itself as its replacement.
UPDATE refresh_tokens SET used_at = @now::timestamptz, replaced_by_jti = jti
WHERE session_id = @session_id AND used_at IS NULL;
