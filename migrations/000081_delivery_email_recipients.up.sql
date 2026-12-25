-- ABOUTME: Adds what the mail server answered per recipient to notification_deliveries.
-- ABOUTME: A retried email goes only to recipients in neither list, and a delivery that reached somebody is not failed.

-- recipients_accepted holds the addresses the mail server took the message for, and
-- recipients_refused those it refused for good, as the channel's config writes them,
-- without the display name. Both stay empty on webhook deliveries.
-- Adding a column with a constant default rewrites no rows.
ALTER TABLE notification_deliveries
    ADD COLUMN IF NOT EXISTS recipients_accepted text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS recipients_refused text[] NOT NULL DEFAULT '{}';
