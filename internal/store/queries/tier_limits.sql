-- ABOUTME: sqlc queries for holding a tier's limit on an org's resources under concurrency.
-- ABOUTME: Used by the store methods that create a limited resource (tier_limit.go).

-- name: LockTierLimit :exec
-- Takes the org's lock for one limited resource until the transaction ends. The count that
-- follows is a statement of its own, so it sees what the previous holder created.
SELECT pg_advisory_xact_lock(sqlc.arg(resource)::int, hashtext(sqlc.arg(org_id)::uuid::text));
