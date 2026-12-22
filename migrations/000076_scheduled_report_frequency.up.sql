-- frequency is how often a report runs. A weekly report runs on weekday, in the
-- report's time zone. A daily report has no weekday. Existing reports are daily.
--
-- The last constraint is an equality so that it is never null. A check accepts null,
-- which "frequency = 'weekly' AND weekday IN (...)" gives for a weekly report without
-- a weekday.
ALTER TABLE scheduled_reports
    ADD COLUMN frequency TEXT NOT NULL DEFAULT 'daily'
        CONSTRAINT scheduled_reports_frequency_check CHECK (frequency IN ('daily', 'weekly')),
    ADD COLUMN weekday TEXT NULL
        CONSTRAINT scheduled_reports_weekday_check CHECK (weekday IN
            ('monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday')),
    ADD CONSTRAINT scheduled_reports_weekly_weekday_check
        CHECK ((frequency = 'weekly') = (weekday IS NOT NULL));
