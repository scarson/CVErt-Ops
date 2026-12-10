-- migrate:no-transaction
-- ABOUTME: Removes chunk progress from notification_deliveries.
-- ABOUTME: A delivery retried after this sends every chunk again.

ALTER TABLE notification_deliveries
    DROP CONSTRAINT IF EXISTS notification_deliveries_chunks_sent_destination,
    DROP CONSTRAINT IF EXISTS notification_deliveries_chunks_sent_nonnegative;

ALTER TABLE notification_deliveries
    DROP COLUMN IF EXISTS chunks_destination,
    DROP COLUMN IF EXISTS chunks_sent;
