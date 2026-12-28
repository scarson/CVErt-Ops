-- ABOUTME: Drops cve_fix_first_seen and with it every recorded first sighting of a distribution fix.
-- ABOUTME: Applying the up migration again seeds the stored fixes with no date.

DROP TABLE IF EXISTS cve_fix_first_seen;
