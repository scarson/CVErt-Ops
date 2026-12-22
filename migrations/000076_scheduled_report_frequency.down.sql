-- A weekly report becomes a daily one. It keeps its next_run_at, which can be up to a
-- week away, and runs daily after that.
ALTER TABLE scheduled_reports
    DROP CONSTRAINT IF EXISTS scheduled_reports_weekly_weekday_check,
    DROP COLUMN IF EXISTS weekday,
    DROP COLUMN IF EXISTS frequency;
