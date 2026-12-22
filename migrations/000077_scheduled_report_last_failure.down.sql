ALTER TABLE scheduled_reports
    DROP CONSTRAINT IF EXISTS scheduled_reports_last_failure_check,
    DROP COLUMN IF EXISTS last_failure_cause,
    DROP COLUMN IF EXISTS last_failure_at;
