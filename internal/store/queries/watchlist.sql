-- ABOUTME: sqlc queries for watchlist and watchlist item management.
-- ABOUTME: All watchlist operations are org-scoped via org_id parameter.

-- name: CreateWatchlist :one
INSERT INTO watchlists (org_id, group_id, name, description)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetWatchlist :one
SELECT * FROM watchlists
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
LIMIT 1;

-- name: GetWatchlistForUpdate :one
-- Locks the watchlist for an edit computed from the values read. Unlike LockWatchlist,
-- this does not hold up an item insert.
SELECT * FROM watchlists
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
FOR NO KEY UPDATE;

-- name: UpdateWatchlist :one
UPDATE watchlists
SET name        = $3,
    description = $4,
    group_id    = $5,
    updated_at  = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteWatchlist :exec
UPDATE watchlists
SET deleted_at = now()
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: SoftDeleteWatchlistItemsOfList :exec
-- Soft-deletes the live items of a watchlist that is being deleted, so that rules and
-- reports still bound to it match nothing.
UPDATE watchlist_items
SET deleted_at = now()
WHERE watchlist_id = $1 AND org_id = $2 AND deleted_at IS NULL;

-- name: CountWatchlistItems :one
SELECT COUNT(*) FROM watchlist_items wi
JOIN watchlists w ON w.id = wi.watchlist_id AND w.deleted_at IS NULL
WHERE wi.watchlist_id = $1 AND wi.deleted_at IS NULL;

-- name: CreateWatchlistItem :one
INSERT INTO watchlist_items (watchlist_id, org_id, item_type, ecosystem, package_name, namespace, cpe_normalized, cve_id, version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: LockWatchlist :one
-- Serializes writers to a watchlist's items: FOR UPDATE also blocks the foreign-key
-- check of a concurrent item insert until the holder commits.
SELECT id FROM watchlists
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
FOR UPDATE;

-- name: LockWatchlistsForShare :exec
-- Locks watchlists until the transaction ends, so that LockWatchlist and a deletion of one of
-- them wait, and waits for one that is not committed. Changes nothing, and locks nothing for a
-- watchlist that the org does not have.
SELECT id FROM watchlists WHERE id = ANY(@ids::uuid[]) AND org_id = @org_id ORDER BY id FOR SHARE;

-- name: ListLiveWatchlistItems :many
-- A null item_type lists every live item, otherwise only the live items of that type.
SELECT * FROM watchlist_items
WHERE watchlist_id = sqlc.arg(watchlist_id) AND org_id = sqlc.arg(org_id) AND deleted_at IS NULL
  AND (sqlc.narg(item_type)::watchlist_item_type IS NULL OR item_type = sqlc.narg(item_type)::watchlist_item_type);

-- name: SoftDeleteWatchlistItemsByID :exec
UPDATE watchlist_items
SET deleted_at = now()
WHERE id = ANY(sqlc.arg(ids)::uuid[]) AND org_id = sqlc.arg(org_id) AND deleted_at IS NULL;

-- name: InsertWatchlistItems :exec
-- Inserts many items in one statement. Each array holds one value per item, with an
-- empty string for a column the item type does not use. A multi-row VALUES list would
-- exceed the 65535 parameter limit at the replace cap.
INSERT INTO watchlist_items (watchlist_id, org_id, item_type, ecosystem, package_name, namespace, cpe_normalized, cve_id, version)
SELECT sqlc.arg(watchlist_id), sqlc.arg(org_id), u.item_type::watchlist_item_type,
       NULLIF(u.ecosystem, ''), NULLIF(u.package_name, ''), NULLIF(u.namespace, ''),
       NULLIF(u.cpe_normalized, ''), NULLIF(u.cve_id, ''), NULLIF(u.version, '')
FROM ROWS FROM (
    unnest(sqlc.arg(item_types)::text[]),
    unnest(sqlc.arg(ecosystems)::text[]),
    unnest(sqlc.arg(package_names)::text[]),
    unnest(sqlc.arg(namespaces)::text[]),
    unnest(sqlc.arg(cpes)::text[]),
    unnest(sqlc.arg(cve_ids)::text[]),
    unnest(sqlc.arg(versions)::text[])
) AS u(item_type, ecosystem, package_name, namespace, cpe_normalized, cve_id, version);

-- name: GetWatchlistItem :one
SELECT wi.* FROM watchlist_items wi
JOIN watchlists w ON w.id = wi.watchlist_id AND w.deleted_at IS NULL
WHERE wi.id = $1 AND wi.watchlist_id = $2 AND wi.org_id = $3 AND wi.deleted_at IS NULL
LIMIT 1;

-- name: SoftDeleteWatchlistItem :one
UPDATE watchlist_items
SET deleted_at = now()
WHERE id = $1 AND watchlist_id = $2 AND org_id = $3 AND deleted_at IS NULL
RETURNING *;

-- name: CountOwnedWatchlistsByIDs :one
-- Validates that all given watchlist IDs belong to the org and are not deleted.
-- Returns the count of owned watchlists; caller checks count == len(ids).
SELECT COUNT(*) FROM watchlists
WHERE id = ANY($1::uuid[]) AND org_id = $2 AND deleted_at IS NULL;

-- name: HasLiveWatchlistItems :one
-- Reports whether any of the watchlists holds a live item in the org. Digest runs bypass
-- RLS, so the org condition is what keeps another org's lists out.
SELECT EXISTS (
    SELECT 1 FROM watchlist_items
    WHERE watchlist_id = ANY(@watchlist_ids::uuid[]) AND org_id = @org_id AND deleted_at IS NULL
);

-- name: CountDeletedWatchlists :one
-- Counts the watchlists that are not live in the org. Digest runs bypass RLS, so the org
-- condition is what keeps another org's lists from counting as this org's.
SELECT count(*) FROM unnest(@watchlist_ids::uuid[]) AS wanted(id)
WHERE NOT EXISTS (
    SELECT 1 FROM watchlists w
    WHERE w.id = wanted.id AND w.org_id = @org_id AND w.deleted_at IS NULL
);
