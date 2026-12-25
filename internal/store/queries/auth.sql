-- ABOUTME: sqlc queries for user authentication operations.
-- ABOUTME: Used by store/auth.go — static CRUD only. No RLS (users is global table).

-- name: CreateUser :one
INSERT INTO users (email, display_name, password_hash, password_hash_version)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: LockSignUp :exec
-- Serializes sign-ups until the end of the transaction. The key is "CVTboot" in ASCII.
SELECT pg_advisory_xact_lock(18953743868325748);

-- name: SignUpUser :one
-- Creates a user and decides in the same statement whether it is the installation's first:
-- no users row exists before it, whatever that user's state or origin. Only the first user can
-- become site admin, and only with a password. With first_user_only, creates nothing and
-- returns no row unless the user is the first. Run LockSignUp earlier in the transaction, so
-- that two sign-ups cannot both be first: this relies on READ COMMITTED, where a statement
-- sees what was committed before it started, so also what the lock's last holder wrote.
WITH installation AS (
    SELECT NOT EXISTS (SELECT 1 FROM users) AS is_empty
)
INSERT INTO users (email, display_name, password_hash, password_hash_version, is_site_admin, email_verified)
SELECT @email::text, @display_name::text, sqlc.narg(password_hash)::text, @password_hash_version::int,
       installation.is_empty AND sqlc.narg(password_hash)::text IS NOT NULL, @email_verified::boolean
FROM installation
WHERE installation.is_empty OR NOT @first_user_only::boolean
RETURNING sqlc.embed(users), (SELECT is_empty FROM installation)::boolean AS is_first;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1 LIMIT 1;

-- name: GetUserByEmail :one
-- Matches the address whatever its letter case (users_email_lower_uq).
SELECT * FROM users WHERE lower(email) = lower(@email) LIMIT 1;

-- name: UpdateLastLogin :exec
UPDATE users SET last_login_at = now() WHERE id = $1;

-- name: IncrementTokenVersion :one
UPDATE users SET token_version = token_version + 1 WHERE id = $1
RETURNING token_version;

-- name: LockUserForCredentialChange :one
-- Locks the user's row before a transaction writes the user's MFA or token rows, and
-- reads the state such a write depends on.
SELECT token_version, disabled_at FROM users WHERE id = $1 FOR NO KEY UPDATE;

-- name: RevokeTokenVersion :execrows
-- Increments token_version only while it is token_version, so revoking the tokens of
-- one version leaves the sessions of a later one alone.
UPDATE users SET token_version = token_version + 1 WHERE id = @id AND token_version = @token_version;

-- name: UpdatePasswordHash :one
-- Sets the password of a user still at token_version, ends the user's sessions by
-- incrementing it, and clears a forced password reset, which the password satisfies.
-- No row means the user is at another token_version.
UPDATE users
SET password_hash = @password_hash, password_hash_version = @password_hash_version,
    token_version = token_version + 1, force_password_reset = false
WHERE id = @id AND token_version = @token_version
RETURNING token_version;

-- name: UpsertUserIdentity :exec
INSERT INTO user_identities (user_id, provider, provider_user_id, email)
VALUES ($1, $2, $3, $4)
ON CONFLICT (provider, provider_user_id)
DO UPDATE SET email = EXCLUDED.email;

-- name: LinkUserIdentity :execrows
-- Links the identity to the user, or updates the email of the link the user has.
-- Returns 0 rows, and changes nothing, if the identity is linked to another user.
INSERT INTO user_identities (user_id, provider, provider_user_id, email)
VALUES ($1, $2, $3, $4)
ON CONFLICT (provider, provider_user_id)
DO UPDATE SET email = EXCLUDED.email WHERE user_identities.user_id = EXCLUDED.user_id;

-- name: DeleteIdentitiesOfProvider :execrows
DELETE FROM user_identities WHERE provider = $1;

-- name: DeleteUserIdentitiesOfProvider :exec
DELETE FROM user_identities WHERE user_id = $1 AND provider = $2;

-- name: GetUserByProviderID :one
SELECT u.* FROM users u
JOIN user_identities ui ON ui.user_id = u.id
WHERE ui.provider = $1 AND ui.provider_user_id = $2
LIMIT 1;

-- name: CreateRefreshToken :exec
INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at, session_id, created_at)
VALUES (@jti, @user_id, @token_version, @expires_at, @session_id, @created_at);

-- name: GetRefreshToken :one
SELECT * FROM refresh_tokens WHERE jti = $1 LIMIT 1;

-- name: MarkRefreshTokenUsedIfUnused :one
-- Marks the token used only if no earlier use committed, and returns its jti.
-- No row means the token was already used or does not exist. Used by RefreshBrowserSession.
UPDATE refresh_tokens
SET used_at = @used_at::timestamptz, replaced_by_jti = @replaced_by_jti
WHERE jti = @jti AND used_at IS NULL
RETURNING jti;

-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM refresh_tokens
WHERE expires_at < now() - interval '60 seconds';

-- name: CountUsers :one
SELECT COUNT(*) FROM users;

-- name: IsSiteAdmin :one
SELECT is_site_admin FROM users WHERE id = $1;

-- name: IsUserEnabled :one
-- Returns true if the user exists and is not disabled. Used by auth middleware.
SELECT CAST(disabled_at IS NULL AS boolean) AS enabled FROM users WHERE id = $1;

-- name: GetUserAuthStatus :one
-- Returns what decides whether the user's access token is accepted. Used by auth middleware.
SELECT
  CAST(disabled_at IS NULL AS boolean) AS enabled,
  force_password_reset,
  token_version
FROM users WHERE id = $1;

-- name: RecordLoginFailure :one
-- Atomically increments failed_login_count and sets locked_at if threshold reached.
UPDATE users
SET failed_login_count = failed_login_count + 1,
    locked_at = CASE
        WHEN failed_login_count + 1 >= @threshold::int THEN COALESCE(locked_at, now())
        ELSE locked_at
    END
WHERE lower(email) = lower(@email)
RETURNING failed_login_count, locked_at;

-- name: RecordLoginSuccess :exec
-- Resets lockout state after a successful login.
UPDATE users SET failed_login_count = 0, locked_at = NULL WHERE lower(email) = lower(@email);

-- name: ClearLoginLock :exec
-- Resets lockout state while the lock set at locked_at is the current one. A caller that read
-- a lock since cleared or replaced changes nothing, so the failures counted since stay.
UPDATE users SET failed_login_count = 0, locked_at = NULL
WHERE lower(email) = lower(@email) AND locked_at = @locked_at::timestamptz;

-- name: GetLoginLockoutState :one
-- Returns lockout state for a user by email.
SELECT failed_login_count, locked_at FROM users WHERE lower(email) = lower(@email);

-- name: LockUserForEmailChange :one
-- Locks the user's row before its address changes, and tells whether @email is another address
-- than the user has, letter case aside.
SELECT (lower(email) <> lower(@email::text))::boolean AS is_other_address
FROM users WHERE id = @id FOR NO KEY UPDATE;

-- name: UpdateUserEmail :exec
-- Updates a user's email. Nobody has verified another address yet. A change of letter case alone
-- leaves the address verified. Only setUserEmail runs it: an address change has more consequences.
UPDATE users
SET email = @email::text, email_verified = email_verified AND lower(email) = lower(@email::text)
WHERE id = @id;

-- name: UpdateUserDisplayName :exec
-- Updates a user's display name. Used by SCIM user provisioning.
UPDATE users SET display_name = $2 WHERE id = $1;

-- name: GetIdentityByProviderAndUser :one
-- Returns the identity row for a given provider and user, or no rows.
SELECT * FROM user_identities
WHERE provider = $1 AND user_id = $2
LIMIT 1;

-- name: ListIdentitiesByProviderAndUsers :many
-- Returns identity rows for a given provider and set of user IDs.
-- Used by SCIM list users to batch-load external IDs.
SELECT * FROM user_identities
WHERE provider = $1 AND user_id = ANY($2::uuid[]);
