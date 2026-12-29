-- ABOUTME: Records the scope of a statement about unassessed package versions.
-- ABOUTME: NULL means no live advisory makes an applicable statement.
ALTER TABLE cve_affected_packages ADD COLUMN unassessed_versions text;
ALTER TABLE cve_affected_packages ADD CONSTRAINT unassessed_versions_kind
    CHECK (unassessed_versions IN ('other', 'unsupported')) NOT VALID;
ALTER TABLE cve_affected_packages VALIDATE CONSTRAINT unassessed_versions_kind;

-- Each release that changes the assessment rule schedules a pass in its migration.
INSERT INTO job_queue (queue, payload, lock_key, max_attempts)
SELECT 'system_assess_versions', '{}'::jsonb, 'system:assess_versions', 5
WHERE EXISTS (SELECT 1 FROM cve_affected_packages)
ON CONFLICT (lock_key) WHERE status IN ('pending', 'running') DO NOTHING;
