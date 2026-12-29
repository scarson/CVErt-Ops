-- ABOUTME: Removes package assessment statements and their value constraint.
-- ABOUTME: The affected ranges and package identities remain intact.
DELETE FROM job_queue WHERE queue = 'system_assess_versions';
-- Removing a statement changes the verdict. Invalidate its hash so a later
-- assessment also signals the restored statement to the batch evaluator.
UPDATE cves SET match_inputs_hash = NULL, date_match_inputs_changed = clock_timestamp()
WHERE cve_id IN (
    SELECT cve_id FROM cve_affected_packages WHERE unassessed_versions IS NOT NULL
);
ALTER TABLE cve_affected_packages DROP COLUMN unassessed_versions;
