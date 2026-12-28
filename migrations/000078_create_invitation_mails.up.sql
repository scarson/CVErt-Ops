-- migrate:no-transaction
-- ABOUTME: Creates invitation_mails, one row per invitation mail, which the hourly limits count.
-- ABOUTME: Rows outlive the invitation they were sent for, and retention deletes them after a day.

-- email is trimmed and in lower case, so every spelling of one address counts together.
-- There is no reference to the invitation: cancelling deletes it, and its mails still count.
-- Rows are never updated.
CREATE TABLE IF NOT EXISTS invitation_mails (
    id          uuid        NOT NULL DEFAULT gen_random_uuid(),
    org_id      uuid        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email       text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT invitation_mails_pkey PRIMARY KEY (id)
);

-- The first two serve the two limits, the second also the foreign key. The third serves retention.
CREATE INDEX CONCURRENTLY IF NOT EXISTS invitation_mails_email_idx ON invitation_mails (email, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS invitation_mails_org_idx ON invitation_mails (org_id, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS invitation_mails_created_at_idx ON invitation_mails (created_at);

GRANT SELECT, INSERT, DELETE ON invitation_mails TO cvert_ops_app;

ALTER TABLE invitation_mails ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitation_mails FORCE ROW LEVEL SECURITY;

CREATE POLICY org_isolation ON invitation_mails
    USING (
        current_setting('app.bypass_rls', TRUE) = 'on'
        OR org_id = NULLIF(current_setting('app.org_id', TRUE), '')::uuid
    )
    WITH CHECK (
        current_setting('app.bypass_rls', TRUE) = 'on'
        OR org_id = NULLIF(current_setting('app.org_id', TRUE), '')::uuid
    );
