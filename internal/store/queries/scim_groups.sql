-- ABOUTME: sqlc queries for SCIM group and membership management.
-- ABOUTME: All queries are org-scoped via RLS. scim_group_members denormalize org_id.

-- name: CreateSCIMGroup :one
INSERT INTO scim_groups (org_id, external_id, display_name)
VALUES ($1, $2, $3) RETURNING *;

-- name: GetSCIMGroupByID :one
SELECT * FROM scim_groups WHERE id = $1 AND org_id = $2;

-- name: GetSCIMGroupByDisplayName :one
SELECT * FROM scim_groups WHERE org_id = $1 AND display_name = $2;

-- name: GetSCIMGroupByExternalID :one
SELECT * FROM scim_groups WHERE org_id = $1 AND external_id = $2;

-- name: ListSCIMGroups :many
SELECT sg.*, COUNT(sgm.user_id)::int AS member_count
FROM scim_groups sg
LEFT JOIN scim_group_members sgm ON sgm.scim_group_id = sg.id
WHERE sg.org_id = $1
GROUP BY sg.id
ORDER BY sg.display_name;

-- name: UpdateSCIMGroup :exec
UPDATE scim_groups SET display_name = $2, external_id = $3, updated_at = now()
WHERE id = $1 AND org_id = $4;

-- name: UpdateSCIMGroupMapping :exec
UPDATE scim_groups SET mapped_role = $2, mapped_group_id = $3, updated_at = now()
WHERE id = $1 AND org_id = $4;

-- name: DeleteSCIMGroup :exec
DELETE FROM scim_groups WHERE id = $1 AND org_id = $2;

-- name: AddSCIMGroupMember :exec
-- Adds the user only if they are a member of the org. Any other user is skipped.
-- FOR KEY SHARE waits out a concurrent RemoveOrgMember, as in AddGroupMember.
INSERT INTO scim_group_members (scim_group_id, user_id, org_id)
SELECT sqlc.arg(scim_group_id), sqlc.arg(user_id), sqlc.arg(org_id)
WHERE EXISTS (
    SELECT 1 FROM org_members m
    WHERE m.org_id = sqlc.arg(org_id) AND m.user_id = sqlc.arg(user_id)
    FOR KEY SHARE
)
ON CONFLICT (scim_group_id, user_id) DO NOTHING;

-- name: RemoveSCIMGroupMember :one
-- Removes the user from the SCIM group and returns the created_at of the org
-- membership the removed row belonged to, which identifies that membership. No
-- row is returned if the user was not in the group or is not in the org.
WITH removed AS (
    DELETE FROM scim_group_members sgm
    WHERE sgm.scim_group_id = sqlc.arg(scim_group_id)
      AND sgm.user_id = sqlc.arg(user_id) AND sgm.org_id = sqlc.arg(org_id)
    RETURNING sgm.user_id, sgm.org_id
)
SELECT om.created_at AS member_since
FROM removed
JOIN org_members om ON om.org_id = removed.org_id AND om.user_id = removed.user_id;

-- name: LockSCIMGroupForMemberChange :one
-- Locks the SCIM group row while one member is added or removed, and reads its
-- mapping. FOR SHARE lets adds and removals of the group run side by side, and
-- makes a mapping change or a delete of the group (FOR UPDATE) wait for them.
SELECT mapped_role, mapped_group_id FROM scim_groups
WHERE id = $1 AND org_id = $2
FOR SHARE;

-- name: LockSCIMGroupForUpdate :one
-- Locks the SCIM group row for a mapping change or a delete, and reads its
-- mapping. FOR UPDATE waits for member adds and removals in progress (FOR SHARE),
-- for org member removals of the group's members (FOR KEY SHARE), and for the
-- foreign key checks of inserts into scim_group_members, and makes later ones wait.
SELECT mapped_role, mapped_group_id FROM scim_groups
WHERE id = $1 AND org_id = $2
FOR UPDATE;

-- name: DeleteSCIMGroupMemberships :many
-- Removes every member of the SCIM group and returns each one's user ID and the
-- created_at of their org membership. Members not in the org are removed but not
-- returned.
WITH removed AS (
    DELETE FROM scim_group_members sgm
    WHERE sgm.scim_group_id = sqlc.arg(scim_group_id) AND sgm.org_id = sqlc.arg(org_id)
    RETURNING sgm.user_id, sgm.org_id
)
SELECT removed.user_id, om.created_at AS member_since
FROM removed
JOIN org_members om ON om.org_id = removed.org_id AND om.user_id = removed.user_id
ORDER BY removed.user_id;

-- name: ListSCIMGroupMemberships :many
-- Lists the SCIM group's members who are in the org, by user ID, each with the
-- created_at of their org membership.
SELECT sgm.user_id, om.created_at AS member_since
FROM scim_group_members sgm
JOIN org_members om ON om.org_id = sgm.org_id AND om.user_id = sgm.user_id
WHERE sgm.scim_group_id = $1 AND sgm.org_id = $2
ORDER BY sgm.user_id;

-- name: LockUserSCIMGroups :exec
-- Locks the rows of the SCIM groups the user is in, in group ID order, before the
-- user's SCIM group rows are deleted. A SCIM group delete holds its group row FOR
-- UPDATE while it deletes that group's rows, so the two queue at the group row
-- and never wait on each other's scim_group_members rows. Locking in one order
-- keeps several removals and group deletes from waiting on each other in a cycle.
SELECT 1 FROM scim_groups sg
WHERE sg.org_id = sqlc.arg(org_id)
  AND sg.id IN (
      SELECT sgm.scim_group_id FROM scim_group_members sgm
      WHERE sgm.org_id = sqlc.arg(org_id) AND sgm.user_id = sqlc.arg(user_id)
  )
ORDER BY sg.id
FOR KEY SHARE;

-- name: DeleteUserSCIMGroupMemberships :exec
-- Removes the user from every SCIM group of the org. Called when the user leaves the org.
DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2;

-- name: ListSCIMGroupMembers :many
SELECT user_id FROM scim_group_members WHERE scim_group_id = $1 AND org_id = $2;

-- name: GetOrgMemberForSCIMRole :one
-- Reads the membership fields that decide whether SCIM may set the user's role,
-- and locks the row until the role is written. FOR NO KEY UPDATE waits for a
-- removal of the membership in progress, and makes a removal wait for this
-- recomputation. It does not block group adds, which take FOR KEY SHARE.
-- created_at identifies the membership: a rejoin inserts a new row.
SELECT role, scim_exempt, created_at FROM org_members
WHERE org_id = $1 AND user_id = $2
FOR NO KEY UPDATE;

-- name: ListUserSCIMGroups :many
SELECT sg.* FROM scim_groups sg
JOIN scim_group_members sgm ON sgm.scim_group_id = sg.id
WHERE sgm.user_id = $1 AND sg.org_id = $2;

-- name: SetSCIMGroupMembers_Delete :exec
DELETE FROM scim_group_members WHERE scim_group_id = $1;

-- name: CountOtherSCIMGroupsWithSameMapping :one
SELECT COUNT(*)::int FROM scim_group_members sgm
JOIN scim_groups sg ON sgm.scim_group_id = sg.id
WHERE sgm.user_id = $1
  AND sg.mapped_group_id = $2
  AND sg.id != $3
  AND sgm.org_id = $4;
