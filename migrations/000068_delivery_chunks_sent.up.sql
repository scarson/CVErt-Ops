-- migrate:no-transaction
-- ABOUTME: Adds chunk progress to notification_deliveries, so a retried chunked webhook delivery resumes at its first unsent chunk.
-- ABOUTME: chunks_sent counts accepted chunks, and chunks_destination identifies the format and URL they went to.

-- The migration runner executes each statement of this file in its own autocommit.

-- A webhook delivery can be sent as several chunks, one request each. chunks_sent
-- counts the chunks the receiver accepted, so a retry resumes at the first unsent
-- chunk. chunks_destination identifies where those chunks went (a hash of the
-- channel's format and URL): when the channel's destination has changed, the count
-- does not apply and every chunk is sent again. A replay sets the count back to 0.
-- Adding a column with a constant default or no default rewrites no rows.
-- The constraints are added NOT VALID in the same statement and validated
-- afterwards, so the table is not locked for the scan.
ALTER TABLE notification_deliveries
    ADD COLUMN IF NOT EXISTS chunks_sent integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS chunks_destination text,
    DROP CONSTRAINT IF EXISTS notification_deliveries_chunks_sent_nonnegative,
    ADD CONSTRAINT notification_deliveries_chunks_sent_nonnegative
        CHECK (chunks_sent >= 0) NOT VALID,
    -- A count of sent chunks means nothing without the destination they went to.
    DROP CONSTRAINT IF EXISTS notification_deliveries_chunks_sent_destination,
    ADD CONSTRAINT notification_deliveries_chunks_sent_destination
        CHECK (chunks_sent = 0 OR chunks_destination IS NOT NULL) NOT VALID;

ALTER TABLE notification_deliveries VALIDATE CONSTRAINT notification_deliveries_chunks_sent_nonnegative;
ALTER TABLE notification_deliveries VALIDATE CONSTRAINT notification_deliveries_chunks_sent_destination;
