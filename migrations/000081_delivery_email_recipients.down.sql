-- ABOUTME: Removes what the mail server answered per recipient from notification_deliveries.
-- ABOUTME: An email retried after this goes to every recipient again.

ALTER TABLE notification_deliveries
    DROP COLUMN IF EXISTS recipients_refused,
    DROP COLUMN IF EXISTS recipients_accepted;
