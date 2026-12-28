-- ABOUTME: Ties every refresh token to its browser session. Existing tokens have no session
-- ABOUTME: and are deleted, which signs every user out once (no users other than dev testers).

-- The migration runner executes each statement of a file on its own, in autocommit,
-- so this file opens its own transaction. The table lock taken first stops a token
-- inserted after the DELETE from making the ALTER fail, and if the ALTER fails
-- anyway, the DELETE rolls back with it. The index is in 000073 because
-- CREATE INDEX CONCURRENTLY cannot run inside a transaction.
BEGIN;
LOCK TABLE refresh_tokens IN ACCESS EXCLUSIVE MODE;
DELETE FROM refresh_tokens;
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS session_id uuid NOT NULL REFERENCES browser_sessions(id) ON DELETE CASCADE;
COMMIT;
