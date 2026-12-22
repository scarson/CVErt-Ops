-- ABOUTME: sqlc queries for browser sessions, the unit a sign-in creates and DBSC binds to a device.
-- ABOUTME: Used by store/browser_session.go. No RLS (browser_sessions is a global table).

-- name: CreateBrowserSession :exec
-- created_at is when the user signed in: no other query writes it. It is at most the database's
-- time, so that a server clock that runs ahead does not make the session count as recent for longer.
INSERT INTO browser_sessions (id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
VALUES (@id, @user_id, @token_version, LEAST(@now::timestamptz, now()), @now, @idle_expires_at);

-- name: GetSignInState :one
-- Whether the user has a password, and whether the session is the user's own, not ended, and
-- began at most window_secs ago by the database's clock.
SELECT (u.password_hash IS NOT NULL)::boolean AS has_password,
       EXISTS (
           SELECT 1 FROM browser_sessions s
           WHERE s.id = @session_id AND s.user_id = u.id AND s.ended_at IS NULL
             AND s.created_at >= now() - make_interval(secs => @window_secs::float8)
       ) AS signed_in_recently
FROM users u WHERE u.id = @user_id;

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

-- name: CreateDBSCChallenge :exec
INSERT INTO dbsc_challenges (challenge_hash, session_id, purpose, created_at, expires_at)
VALUES (@challenge_hash, @session_id, @purpose, @now, @expires_at);

-- name: GetUsableDBSCChallengeSession :one
-- Names the session an unused, unexpired challenge of the purpose was issued to, without a lock.
SELECT session_id FROM dbsc_challenges
WHERE challenge_hash = @challenge_hash AND purpose = @purpose
  AND used_at IS NULL AND expires_at > @now;

-- name: UseDBSCChallengeForSession :one
-- Consumes a challenge only if it is unused, unexpired, of the purpose and issued to the session.
UPDATE dbsc_challenges SET used_at = @now::timestamptz
WHERE challenge_hash = @challenge_hash AND purpose = @purpose AND session_id = @session_id
  AND used_at IS NULL AND expires_at > @now
RETURNING session_id;

-- name: DBSCChallengeCreatedSince :one
SELECT EXISTS (
    SELECT 1 FROM dbsc_challenges
    WHERE session_id = @session_id AND purpose = @purpose AND created_at > @since
) AS created;

-- name: TrimDBSCRefreshChallenges :exec
-- Keeps five unused refresh challenges of the session, the kept one and the four newest others, and
-- deletes the other unused ones. The kept one is the challenge just stored, which the caller returns
-- whatever its creation time.
DELETE FROM dbsc_challenges AS c
WHERE c.session_id = @session_id AND c.purpose = 'refresh' AND c.used_at IS NULL
  AND c.challenge_hash <> @kept_hash
  AND c.challenge_hash NOT IN (
    SELECT k.challenge_hash FROM dbsc_challenges AS k
    WHERE k.session_id = @session_id AND k.purpose = 'refresh' AND k.used_at IS NULL
      AND k.challenge_hash <> @kept_hash
    ORDER BY k.created_at DESC LIMIT 4);

-- name: SetBrowserSessionDBSCKey :exec
UPDATE browser_sessions
SET dbsc_public_key = @public_key::jsonb, dbsc_alg = @alg::text, dbsc_registered_at = @now::timestamptz, dbsc_confirmed_at = NULL
WHERE id = @id;

-- name: ConfirmBrowserSessionDBSC :exec
UPDATE browser_sessions SET dbsc_confirmed_at = @now::timestamptz WHERE id = @id AND dbsc_confirmed_at IS NULL;
