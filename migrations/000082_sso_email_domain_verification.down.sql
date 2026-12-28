-- migrate:no-transaction
-- Each statement does nothing the second time, after a run that stopped part way, except the
-- delete, which needs the column verified_at: it is dropped last.

REVOKE UPDATE (verified_at) ON sso_email_domains FROM cvert_ops_app;

-- sso_email_domains has FORCE ROW LEVEL SECURITY, so a migration role that is not a
-- superuser matches no rows without this setting.
SET app.bypass_rls = 'on';

-- The primary key below allows one row per domain. Keep the verified one, or one of the others.
DELETE FROM sso_email_domains d USING sso_email_domains kept
WHERE kept.domain = d.domain
  AND (d.verified_at IS NULL, d.sso_connection_id) > (kept.verified_at IS NULL, kept.sso_connection_id);

RESET app.bypass_rls;

ALTER TABLE sso_email_domains
    DROP CONSTRAINT IF EXISTS sso_email_domains_pkey,
    ADD CONSTRAINT sso_email_domains_pkey PRIMARY KEY (domain);

DROP INDEX CONCURRENTLY IF EXISTS sso_email_domains_verified_uq;

ALTER TABLE sso_email_domains
    DROP COLUMN IF EXISTS verified_at,
    DROP COLUMN IF EXISTS verification_token;
