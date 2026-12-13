-- ABOUTME: sqlc queries for group management.
-- ABOUTME: All group operations are org-scoped via org_id parameter.

-- name: CreateGroup :one
INSERT INTO groups (org_id, name, description) VALUES ($1, $2, $3) RETURNING *;

-- name: GetGroup :one
SELECT * FROM groups WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL LIMIT 1;

-- name: ListOrgGroups :many
SELECT * FROM groups WHERE org_id = $1 AND deleted_at IS NULL ORDER BY name;

-- name: UpdateGroup :exec
UPDATE groups SET name = $3, description = $4 WHERE id = $1 AND org_id = $2;

-- name: SoftDeleteGroup :exec
UPDATE groups SET deleted_at = now() WHERE id = $1 AND org_id = $2;

-- name: AddGroupMember :one
-- Only a member of the org may join one of its groups. eligible and inserted are
-- reported separately: a repeat add of a member inserts no row (ON CONFLICT DO
-- NOTHING) but is still eligible.
WITH eligible AS (
    SELECT 1 FROM org_members m
    WHERE m.org_id = sqlc.arg(org_id) AND m.user_id = sqlc.arg(user_id)
), inserted AS (
    INSERT INTO group_members (org_id, group_id, user_id)
    SELECT sqlc.arg(org_id), sqlc.arg(group_id), sqlc.arg(user_id)
    WHERE EXISTS (SELECT 1 FROM eligible)
    ON CONFLICT (group_id, user_id) DO NOTHING
    RETURNING 1
)
SELECT EXISTS (SELECT 1 FROM eligible) AS eligible,
       EXISTS (SELECT 1 FROM inserted) AS inserted;

-- name: RemoveGroupMember :exec
DELETE FROM group_members WHERE group_id = $1 AND user_id = $2 AND org_id = $3;

-- name: ListGroupMembers :many
SELECT gm.*, u.email, u.display_name
FROM group_members gm JOIN users u ON u.id = gm.user_id
WHERE gm.group_id = $1 AND gm.org_id = $2
ORDER BY u.display_name;

-- name: AddGroupMemberSCIMManaged :exec
INSERT INTO group_members (group_id, user_id, org_id, scim_managed)
VALUES ($1, $2, $3, true)
ON CONFLICT (group_id, user_id) DO NOTHING;

-- name: RemoveSCIMManagedGroupMember :exec
DELETE FROM group_members
WHERE group_id = $1 AND user_id = $2 AND org_id = $3 AND scim_managed = true;

-- name: IsGroupMemberSCIMManaged :one
SELECT scim_managed FROM group_members WHERE group_id = $1 AND user_id = $2;

-- name: GetGroupIfActive :one
SELECT * FROM groups WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;
