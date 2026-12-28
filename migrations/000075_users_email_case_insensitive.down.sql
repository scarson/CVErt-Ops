-- migrate:no-transaction
-- ABOUTME: Makes account emails unique by exact text, with a unique index on email.
-- ABOUTME: Down migration for 000075_users_email_case_insensitive.

-- A concurrent build that fails leaves an invalid index of this name, which
-- IF NOT EXISTS would accept as the finished one.
DROP INDEX CONCURRENTLY IF EXISTS users_email_uq;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS users_email_uq ON users (email);

DROP INDEX CONCURRENTLY IF EXISTS users_email_lower_uq;
