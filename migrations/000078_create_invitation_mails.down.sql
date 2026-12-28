-- migrate:no-transaction
-- ABOUTME: Drops invitation_mails with its indexes and policy.
-- ABOUTME: Down migration for 000078_create_invitation_mails.

DROP INDEX CONCURRENTLY IF EXISTS invitation_mails_created_at_idx;
DROP INDEX CONCURRENTLY IF EXISTS invitation_mails_org_idx;
DROP INDEX CONCURRENTLY IF EXISTS invitation_mails_email_idx;
DROP TABLE IF EXISTS invitation_mails;
