-- When a report's digest run last failed, and why. Both are null when no run failed since
-- the last one that succeeded. The cause is one of a fixed set, never the text of an error,
-- because the org reads it.
--
-- The last constraint compares two values that are never null, so it is never null, which a
-- check would accept.
ALTER TABLE scheduled_reports
    ADD COLUMN last_failure_at TIMESTAMPTZ NULL,
    ADD COLUMN last_failure_cause TEXT NULL
        CONSTRAINT scheduled_reports_last_failure_cause_check
            CHECK (last_failure_cause IN ('timeout', 'schedule', 'internal')),
    ADD CONSTRAINT scheduled_reports_last_failure_check
        CHECK ((last_failure_at IS NULL) = (last_failure_cause IS NULL));
