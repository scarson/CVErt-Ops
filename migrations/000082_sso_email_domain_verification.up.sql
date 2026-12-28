-- migrate:no-transaction
-- ABOUTME: Adds the proof of ownership of SSO email domains: a value to publish in DNS and when it was found.
-- ABOUTME: Several organizations can list a domain, and one can have it verified.

-- Each statement can run again after a run that stopped part way.

-- verification_token is the value the organization publishes for the domain. The default is
-- evaluated per row, so existing rows get a value each. They start unverified.
-- Two random UUIDs hold 244 random bits.
ALTER TABLE sso_email_domains
    ADD COLUMN IF NOT EXISTS verification_token text NOT NULL
        DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''),
    ADD COLUMN IF NOT EXISTS verified_at timestamptz;

COMMENT ON COLUMN sso_email_domains.verified_at IS
    'When the token was found in the domain''s DNS, null while ownership is unproven.';

-- The connection has its own index, sso_email_domains_connection_idx.
ALTER TABLE sso_email_domains
    DROP CONSTRAINT IF EXISTS sso_email_domains_pkey,
    ADD CONSTRAINT sso_email_domains_pkey PRIMARY KEY (domain, sso_connection_id);

-- An interrupted CREATE INDEX CONCURRENTLY leaves an invalid index that IF NOT EXISTS
-- would accept, so an index of this name is dropped first.
DROP INDEX CONCURRENTLY IF EXISTS sso_email_domains_verified_uq;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS sso_email_domains_verified_uq
    ON sso_email_domains (domain) WHERE verified_at IS NOT NULL;

GRANT UPDATE (verified_at) ON sso_email_domains TO cvert_ops_app;
