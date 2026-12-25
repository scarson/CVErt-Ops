-- migrate:no-transaction
-- DROP INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).

DROP INDEX CONCURRENTLY IF EXISTS alert_events_resolved_at_idx;

ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_resolved_at_matches_state;

ALTER TABLE alert_events DROP COLUMN IF EXISTS resolved_at;
