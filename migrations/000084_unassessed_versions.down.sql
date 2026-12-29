-- ABOUTME: Removes package assessment statements and their value constraint.
-- ABOUTME: The affected ranges and package identities remain intact.
DELETE FROM job_queue WHERE queue = 'system_assess_versions';
ALTER TABLE cve_affected_packages DROP COLUMN unassessed_versions;
