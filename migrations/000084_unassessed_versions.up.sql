-- ABOUTME: Records the scope of a statement about unassessed package versions.
-- ABOUTME: NULL means no live advisory makes an applicable statement.
ALTER TABLE cve_affected_packages ADD COLUMN unassessed_versions text;
ALTER TABLE cve_affected_packages ADD CONSTRAINT unassessed_versions_kind
    CHECK (unassessed_versions IN ('other', 'unsupported')) NOT VALID;
ALTER TABLE cve_affected_packages VALIDATE CONSTRAINT unassessed_versions_kind;
