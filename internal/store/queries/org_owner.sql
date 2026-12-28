-- ABOUTME: sqlc queries that decide whether an owner's membership may be removed or deactivated.
-- ABOUTME: Used by the store methods that keep an active owner in every org (org_owner.go).

-- name: LockMemberAndActiveOwners :many
-- Locks the member's own membership and those of the org's owners that are not deactivated, in
-- user ID order (the lock order in scim_roles.go), and returns them as they are under the lock:
-- a change of one of them in progress is waited for, and later ones wait. A membership that is
-- removed, or an owner who is deactivated, during the wait is not in the result.
SELECT user_id, role FROM org_members
WHERE org_id = @org_id
  AND (user_id = @user_id OR (role = 'owner' AND deactivated_at IS NULL))
ORDER BY user_id
FOR NO KEY UPDATE;

-- name: IsAnyAccountEnabled :one
-- Whether at least one of the accounts is not disabled.
SELECT EXISTS (
    SELECT 1 FROM users WHERE id = ANY(@user_ids::uuid[]) AND disabled_at IS NULL
)::boolean AS enabled;
