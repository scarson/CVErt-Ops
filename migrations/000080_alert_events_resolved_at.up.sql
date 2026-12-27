-- migrate:no-transaction
-- CREATE INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).
-- The migration runner executes each statement of this file in its own autocommit, so
-- each is written to do nothing the second time after a run that stopped part way.

-- resolved_at is when a resolved event closed, and null while the event is open.
-- Retention deletes a resolved event by the age of this time.
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS resolved_at timestamptz;

COMMENT ON COLUMN alert_events.resolved_at IS
    'When the event resolved, null while it is open (last_match_state). A reopen sets it to null.';

-- alert_events has FORCE ROW LEVEL SECURITY, so a migration role that is not a
-- superuser matches no rows without this setting.
SET app.bypass_rls = 'on';

-- No column holds when an event of an earlier version resolved. The time of this
-- migration is the latest it can have been, so retention keeps the event a full window.
UPDATE alert_events SET resolved_at = now()
WHERE NOT last_match_state AND resolved_at IS NULL;

RESET app.bypass_rls;

ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_resolved_at_matches_state;

ALTER TABLE alert_events ADD CONSTRAINT alert_events_resolved_at_matches_state
    CHECK (last_match_state = (resolved_at IS NULL)) NOT VALID;

ALTER TABLE alert_events VALIDATE CONSTRAINT alert_events_resolved_at_matches_state;

-- An interrupted CREATE INDEX CONCURRENTLY leaves an invalid index that IF NOT EXISTS
-- would accept, so an index of this name is dropped first.
DROP INDEX CONCURRENTLY IF EXISTS alert_events_resolved_at_idx;

-- Retention: WHERE resolved_at < $1 ORDER BY resolved_at LIMIT n.
CREATE INDEX CONCURRENTLY IF NOT EXISTS alert_events_resolved_at_idx
    ON alert_events (resolved_at) WHERE resolved_at IS NOT NULL;
