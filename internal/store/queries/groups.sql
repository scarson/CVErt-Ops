-- ABOUTME: sqlc queries for group management.
-- ABOUTME: All group operations are org-scoped via org_id parameter.

-- name: CreateGroup :one
INSERT INTO groups (org_id, name, description) VALUES ($1, $2, $3) RETURNING *;

-- name: GetGroup :one
SELECT * FROM groups WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL LIMIT 1;

-- name: ListOrgGroups :many
SELECT * FROM groups WHERE org_id = $1 AND deleted_at IS NULL ORDER BY name;

-- name: GetGroupForUpdate :one
-- Locks the group for an edit computed from the values read. Unlike FOR UPDATE, this
-- does not hold up a membership insert.
SELECT * FROM groups WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL FOR NO KEY UPDATE;

-- name: UpdateGroup :one
UPDATE groups SET name = $3, description = $4
WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteGroup :exec
UPDATE groups SET deleted_at = now() WHERE id = $1 AND org_id = $2;

-- name: AddGroupMember :one
-- Only a member of the org may join one of its groups. eligible and inserted are
-- reported separately: a repeat add of a member inserts no row (ON CONFLICT DO
-- NOTHING) but is still eligible. FOR KEY SHARE makes an add that runs while
-- RemoveOrgMember deletes the membership wait for that removal and then add
-- nothing, so its group row cannot outlive the membership.
WITH eligible AS (
    SELECT 1 FROM org_members m
    WHERE m.org_id = sqlc.arg(org_id) AND m.user_id = sqlc.arg(user_id)
    FOR KEY SHARE
), inserted AS (
    INSERT INTO group_members (org_id, group_id, user_id)
    SELECT sqlc.arg(org_id), sqlc.arg(group_id), sqlc.arg(user_id)
    WHERE EXISTS (SELECT 1 FROM eligible)
    ON CONFLICT (group_id, user_id) DO NOTHING
    RETURNING 1
)
SELECT EXISTS (SELECT 1 FROM eligible) AS eligible,
       EXISTS (SELECT 1 FROM inserted) AS inserted;

-- name: RemoveGroupMember :execrows
DELETE FROM group_members WHERE group_id = $1 AND user_id = $2 AND org_id = $3;

-- name: ListGroupMembers :many
-- Lists only users who are members of the org, deactivated members included:
-- a group row whose user has left the org is not shown.
SELECT gm.*, u.email, u.display_name
FROM group_members gm
JOIN users u ON u.id = gm.user_id
JOIN org_members om ON om.org_id = gm.org_id AND om.user_id = gm.user_id
WHERE gm.group_id = $1 AND gm.org_id = $2
ORDER BY u.display_name;

-- name: AddGroupMemberSCIMManaged :exec
-- Adds the user on behalf of the SCIM group scim_group_id, only if they are a
-- member of the org and of that SCIM group when the insert runs. Any other user
-- is skipped. Removal from the org deletes the SCIM group row, so a SCIM request
-- still running from before a removal adds a rejoined user only if they are in
-- the SCIM group again. FOR KEY SHARE waits out a concurrent RemoveOrgMember, as
-- in AddGroupMember.
INSERT INTO group_members (group_id, user_id, org_id, scim_managed)
SELECT sqlc.arg(group_id), sqlc.arg(user_id), sqlc.arg(org_id), true
WHERE EXISTS (
    SELECT 1 FROM org_members m
    WHERE m.org_id = sqlc.arg(org_id) AND m.user_id = sqlc.arg(user_id)
    FOR KEY SHARE
)
AND EXISTS (
    SELECT 1 FROM scim_group_members sgm
    WHERE sgm.scim_group_id = sqlc.arg(scim_group_id)
      AND sgm.user_id = sqlc.arg(user_id) AND sgm.org_id = sqlc.arg(org_id)
)
ON CONFLICT (group_id, user_id) DO NOTHING;

-- name: AddUserToSCIMMappedGroups :exec
-- Adds the user, as a SCIM-managed member, to each group that one of their SCIM groups maps.
-- A deleted group and a membership that is there already are left as they are.
INSERT INTO group_members (group_id, user_id, org_id, scim_managed)
SELECT DISTINCT g.id, sgm.user_id, sgm.org_id, true
FROM scim_group_members sgm
JOIN scim_groups sg ON sg.id = sgm.scim_group_id AND sg.org_id = sgm.org_id
JOIN groups g ON g.id = sg.mapped_group_id AND g.org_id = sg.org_id AND g.deleted_at IS NULL
WHERE sgm.org_id = $1 AND sgm.user_id = $2
ON CONFLICT (group_id, user_id) DO NOTHING;

-- name: RemoveUserFromOtherSCIMMappedGroups :exec
-- Removes the user's SCIM-managed membership of each group that SCIM groups map, but none of
-- the user's. A group that no SCIM group maps keeps the user: deleting a SCIM group takes
-- nobody out of the group it mapped.
DELETE FROM group_members gm
WHERE gm.org_id = $1 AND gm.user_id = $2 AND gm.scim_managed
  AND EXISTS (
      SELECT 1 FROM scim_groups sg
      WHERE sg.org_id = gm.org_id AND sg.mapped_group_id = gm.group_id
  )
  AND NOT EXISTS (
      SELECT 1 FROM scim_groups sg
      JOIN scim_group_members sgm ON sgm.scim_group_id = sg.id AND sgm.org_id = sg.org_id
      WHERE sg.org_id = gm.org_id AND sg.mapped_group_id = gm.group_id AND sgm.user_id = gm.user_id
  );

-- name: DeleteUserGroupMemberships :exec
-- Removes the user from every group of the org. Called when the user leaves the org.
DELETE FROM group_members WHERE org_id = $1 AND user_id = $2;

-- name: RemoveSCIMManagedGroupMember :exec
DELETE FROM group_members
WHERE group_id = $1 AND user_id = $2 AND org_id = $3 AND scim_managed = true;

-- name: IsGroupMemberSCIMManaged :one
SELECT scim_managed FROM group_members WHERE group_id = $1 AND user_id = $2;

-- name: GetGroupIfActive :one
SELECT * FROM groups WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL;
