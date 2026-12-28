-- migrate:no-transaction
-- DROP INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).

DROP INDEX CONCURRENTLY IF EXISTS alert_events_fanout_pending_idx;

ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_fanout_payload_not_suppressed;

ALTER TABLE alert_events DROP COLUMN IF EXISTS fanout_payload;
