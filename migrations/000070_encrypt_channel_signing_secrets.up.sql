-- ABOUTME: Replaces the plaintext webhook signing secret columns with AES-256-GCM ciphertext columns.
-- ABOUTME: Drops every stored secret. An admin rotates a webhook channel's secret to give it a new one.

-- The plaintext secrets are not carried over: the migration cannot encrypt them,
-- because the key is not available to SQL. A webhook channel has no secret after
-- this migration, and its deliveries fail until an admin rotates the secret.
--
-- Each ciphertext is nonce || sealed secret, sealed with SSO_ENCRYPTION_KEY and the
-- associated data "webhook_signing_secret:" followed by the channel ID. NULL means
-- no secret. The secondary column holds the former primary during a rotation.
ALTER TABLE notification_channels DROP COLUMN IF EXISTS signing_secret;
ALTER TABLE notification_channels DROP COLUMN IF EXISTS signing_secret_secondary;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS signing_secret_enc BYTEA NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS signing_secret_secondary_enc BYTEA NULL;
