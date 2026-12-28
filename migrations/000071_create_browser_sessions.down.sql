-- migrate:no-transaction
-- ABOUTME: Drops dbsc_challenges and browser_sessions with their indexes.
-- ABOUTME: Down migration for 000071_create_browser_sessions.

DROP INDEX CONCURRENTLY IF EXISTS dbsc_challenges_expires_idx;
DROP INDEX CONCURRENTLY IF EXISTS dbsc_challenges_session_idx;
DROP INDEX CONCURRENTLY IF EXISTS browser_sessions_idle_idx;
DROP INDEX CONCURRENTLY IF EXISTS browser_sessions_user_idx;
DROP TABLE IF EXISTS dbsc_challenges;
DROP TABLE IF EXISTS browser_sessions;
