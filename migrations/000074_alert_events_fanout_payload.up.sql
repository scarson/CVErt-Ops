-- migrate:no-transaction
-- CREATE INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).
-- The migration runner executes each statement of this file in its own autocommit.

-- fanout_payload is the delivery snapshot (the JSON the dispatcher sends) of the
-- event's latest fire with delivery enabled, kept until a fan-out claims it or a
-- newer fire retires it. Claiming or retiring sets it to null. A reopen stores the
-- reopening fire's payload. Its meaning depends on the event's state:
--
--     event      fanout_payload   meaning
--     open       not null         owed: the evaluator's fan-out and recovery can claim it
--     resolved   not null         left over: only a fan-out the evaluator already called
--                                 for a fire of the event can claim it. Recovery does
--                                 not, and retention deletes it with the event.
--     either     null             nothing to claim
--
-- A suppressed fire stores no payload, which the check constraint enforces.
-- Existing rows get null.
--
-- Each statement can be run again after a partial failure. The constraint is
-- dropped and added again. An index left invalid by a failed concurrent build is
-- dropped before the build, since CREATE INDEX IF NOT EXISTS would keep it.
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS fanout_payload jsonb;

COMMENT ON COLUMN alert_events.fanout_payload IS
    'Delivery snapshot of the latest fire with delivery enabled, set to null when a fan-out claims it or a newer fire retires it.';

ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_fanout_payload_not_suppressed;

-- Added NOT VALID and then validated, so the validation scan does not hold the
-- ACCESS EXCLUSIVE lock that ADD CONSTRAINT takes.
ALTER TABLE alert_events ADD CONSTRAINT alert_events_fanout_payload_not_suppressed
    CHECK (fanout_payload IS NULL OR NOT suppress_delivery) NOT VALID;

ALTER TABLE alert_events VALIDATE CONSTRAINT alert_events_fanout_payload_not_suppressed;

DROP INDEX CONCURRENTLY IF EXISTS alert_events_fanout_pending_idx;

-- Recovery's scan: the owed fan-outs of open events, oldest fire first.
CREATE INDEX CONCURRENTLY IF NOT EXISTS alert_events_fanout_pending_idx
    ON alert_events (last_fired_at, id) WHERE fanout_payload IS NOT NULL AND last_match_state;
