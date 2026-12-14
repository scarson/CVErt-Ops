-- ABOUTME: Removes the browser session reference from refresh tokens.
-- ABOUTME: Down migration for 000072_refresh_tokens_session_id.

ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS session_id;
