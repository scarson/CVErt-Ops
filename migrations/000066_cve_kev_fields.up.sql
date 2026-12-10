-- ABOUTME: Adds the CISA KEV columns kev_ransomware_use, kev_date_added and kev_due_date to cves.
-- ABOUTME: Removes catalog_version from the KEV feed cursor so the next KEV run fills them.

-- CISA KEV values that alert rules and the API read as CVE fields.
-- kev_ransomware_use is true when KEV's knownRansomwareCampaignUse is "Known",
-- and false for "Unknown" and for CVEs not in KEV.
-- kev_date_added and kev_due_date are KEV's dateAdded and dueDate, calendar
-- dates stored as 00:00 UTC on that date, and NULL for CVEs not in KEV.
-- A constant default on a NOT NULL column and nullable columns with no default
-- are catalog-only changes, so adding them rewrites no rows. There is no index:
-- KEV holds about 1,500 CVEs.
ALTER TABLE cves
    ADD COLUMN IF NOT EXISTS kev_ransomware_use bool NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS kev_date_added timestamptz,
    ADD COLUMN IF NOT EXISTS kev_due_date timestamptz;

-- Backfill through the feed, not through SQL on cves. The KEV adapter skips the
-- catalogue's records only when CISA's catalogVersion equals the stored cursor's
-- catalog_version (parseKEV in internal/feed/kev/adapter.go). Removing the key
-- leaves an empty stored version, which never matches, so the next KEV run
-- emits every record. The merge then writes each record's KEV values to its
-- cve_sources row and recomputes the cves row, which fills these columns.
-- date_released is informational and is kept. A database that has never run
-- KEV has no row, and this changes nothing. The adapter skips the records only
-- when the stored cursor's patch_version also equals its own, so a cursor without
-- patch_version that a KEV job stores during the upgrade also leads to a full emit.
UPDATE feed_sync_state
SET cursor_json = cursor_json - 'catalog_version'
WHERE feed_name = 'kev';
