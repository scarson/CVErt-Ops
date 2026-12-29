-- migrate:no-transaction
-- CREATE INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).
-- Each statement can run again after a run that stopped part way. An interrupted build leaves
-- an invalid index that IF NOT EXISTS would accept, so each index is dropped before it is built.

-- The version of a package the org runs, as the ecosystem writes it. NULL means every
-- version. The API refuses one for an ecosystem whose versions cannot be compared.
ALTER TABLE watchlist_items
    ADD COLUMN IF NOT EXISTS version TEXT NULL CHECK (char_length(version) BETWEEN 1 AND 256);

ALTER TABLE watchlist_items
    DROP CONSTRAINT IF EXISTS wi_version_package,
    ADD CONSTRAINT wi_version_package CHECK (version IS NULL OR item_type = 'package');

-- Partial unique: one active entry per (watchlist, ecosystem, package_name, version). A
-- lockfile can hold several versions of one package. NULLS NOT DISTINCT keeps an item with
-- no version unique per package. The largest key is about 2,300 bytes: 64, 255 and 256
-- characters of at most 4 bytes, and a UUID (pitfall DB-26).
DROP INDEX CONCURRENTLY IF EXISTS watchlist_items_pkg_version_uq;
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS watchlist_items_pkg_version_uq
    ON watchlist_items (watchlist_id, ecosystem, package_name, version) NULLS NOT DISTINCT
    WHERE item_type = 'package' AND deleted_at IS NULL;

DROP INDEX CONCURRENTLY IF EXISTS watchlist_items_pkg_uq;

-- The batch and EPSS alert evaluators poll for items with a version added or removed since
-- their cursor, as they do for CVE items (watchlist_items_cve_changed_idx).
DROP INDEX CONCURRENTLY IF EXISTS watchlist_items_version_changed_idx;
CREATE INDEX CONCURRENTLY IF NOT EXISTS watchlist_items_version_changed_idx
    ON watchlist_items (GREATEST(created_at, deleted_at))
    WHERE version IS NOT NULL;
