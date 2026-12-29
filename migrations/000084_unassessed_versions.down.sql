-- ABOUTME: Removes package assessment statements and their value constraint.
-- ABOUTME: The affected ranges and package identities remain intact.
ALTER TABLE cve_affected_packages DROP COLUMN unassessed_versions;
