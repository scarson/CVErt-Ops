-- migrate:no-transaction
-- ABOUTME: Creates browser_sessions (one row per full sign-in, the unit DBSC binds to a device)
-- ABOUTME: and dbsc_challenges (single-use registration and refresh challenges, stored hashed).

-- Global tables without RLS, like refresh_tokens. No column defaults to now():
-- every timestamp is written from the application's clock.
CREATE TABLE IF NOT EXISTS browser_sessions (
    id                   uuid        NOT NULL,
    user_id              uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_version        int         NOT NULL,
    created_at           timestamptz NOT NULL,
    last_renewed_at      timestamptz NOT NULL,
    idle_expires_at      timestamptz NOT NULL,
    ended_at             timestamptz NULL,
    end_reason           text        NULL CHECK (end_reason IN ('logout', 'sign_in', 'invalid_proof', 'user_state')),
    dbsc_public_key      jsonb       NULL,
    dbsc_alg             text        NULL CHECK (dbsc_alg IN ('ES256', 'RS256')),
    dbsc_registered_at   timestamptz NULL,
    dbsc_confirmed_at    timestamptz NULL,
    CONSTRAINT browser_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT browser_sessions_end_complete CHECK ((ended_at IS NULL) = (end_reason IS NULL)),
    CONSTRAINT browser_sessions_key_complete CHECK ((dbsc_public_key IS NULL) = (dbsc_alg IS NULL) AND (dbsc_public_key IS NULL) = (dbsc_registered_at IS NULL)),
    CONSTRAINT browser_sessions_confirmed_needs_key CHECK (dbsc_confirmed_at IS NULL OR dbsc_registered_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS dbsc_challenges (
    challenge_hash  bytea       NOT NULL,
    session_id      uuid        NOT NULL REFERENCES browser_sessions(id) ON DELETE CASCADE,
    purpose         text        NOT NULL CHECK (purpose IN ('registration', 'refresh')),
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz NULL,
    CONSTRAINT dbsc_challenges_pkey PRIMARY KEY (challenge_hash)
);

CREATE INDEX CONCURRENTLY IF NOT EXISTS browser_sessions_user_idx ON browser_sessions (user_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS browser_sessions_idle_idx ON browser_sessions (idle_expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS dbsc_challenges_session_idx ON dbsc_challenges (session_id, purpose, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS dbsc_challenges_expires_idx ON dbsc_challenges (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON browser_sessions TO cvert_ops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbsc_challenges TO cvert_ops_app;
