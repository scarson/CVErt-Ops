-- migrate:no-transaction
-- ABOUTME: Indexes refresh_tokens by browser session.
-- ABOUTME: Serves the lookups of a session's tokens and the cascade when a session is deleted.

-- Not partial: deleting a session cascades to all of its tokens, used ones too,
-- and that lookup needs an index over every row.
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_session_idx ON refresh_tokens (session_id);
