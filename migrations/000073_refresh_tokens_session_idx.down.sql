-- migrate:no-transaction
-- ABOUTME: Drops the refresh_tokens index by browser session.
-- ABOUTME: Down migration for 000073_refresh_tokens_session_idx.

DROP INDEX CONCURRENTLY IF EXISTS refresh_tokens_session_idx;
