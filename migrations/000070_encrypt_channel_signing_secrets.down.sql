-- ABOUTME: Restores the plaintext webhook signing secret columns, empty, and drops the ciphertext columns.
-- ABOUTME: Every stored secret is lost. An admin rotates a webhook channel's secret to give it a new one.

ALTER TABLE notification_channels DROP COLUMN IF EXISTS signing_secret_enc;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS signing_secret_secondary_enc;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS signing_secret TEXT NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS signing_secret_secondary TEXT NULL;
