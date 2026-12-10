-- Drops the CISA KEV columns from cves. The KEV feed cursor is not restored:
-- without its catalog_version the next KEV run re-emits the catalogue once,
-- which the merge handles as an ordinary re-ingest.
ALTER TABLE cves
    DROP COLUMN IF EXISTS kev_due_date,
    DROP COLUMN IF EXISTS kev_date_added,
    DROP COLUMN IF EXISTS kev_ransomware_use;
