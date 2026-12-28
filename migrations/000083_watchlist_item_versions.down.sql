-- migrate:no-transaction
-- DROP INDEX CONCURRENTLY cannot run inside a transaction block (pitfall 11.2).

-- Without the column an item with a version would match every version, and two versions of
-- one package would break the unique index below.
DELETE FROM watchlist_items WHERE version IS NOT NULL;

DROP INDEX CONCURRENTLY IF EXISTS watchlist_items_version_changed_idx;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS watchlist_items_pkg_uq
    ON watchlist_items (watchlist_id, ecosystem, package_name)
    WHERE item_type = 'package' AND deleted_at IS NULL;

DROP INDEX CONCURRENTLY IF EXISTS watchlist_items_pkg_version_uq;

ALTER TABLE watchlist_items DROP CONSTRAINT IF EXISTS wi_version_package;
ALTER TABLE watchlist_items DROP COLUMN IF EXISTS version;
