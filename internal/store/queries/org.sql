-- ABOUTME: sqlc queries for organization and membership management.
-- ABOUTME: Org-scoped methods take org_id as a parameter (Layer 1 isolation).

-- name: CreateOrg :one
INSERT INTO organizations (name) VALUES ($1) RETURNING *;

-- name: GetOrgForUpdate :one
-- FOR NO KEY UPDATE is the lock an UPDATE of these columns takes, so an insert that
-- references the org does not wait for the edit.
SELECT * FROM organizations WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE;

-- name: UpdateOrg :one
UPDATE organizations SET name = $2 WHERE id = $1 AND deleted_at IS NULL
RETURNING *;

-- name: GetOrgByID :one
SELECT * FROM organizations WHERE id = $1 AND deleted_at IS NULL LIMIT 1;

-- name: CreateOrgMember :execrows
-- Returns 0 rows, and changes nothing, if the user is already a member.
INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, $3)
ON CONFLICT (org_id, user_id) DO NOTHING;

-- name: GetOrgMemberRole :one
SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2 LIMIT 1;

-- name: GetOrgMemberRoleAndStatus :one
-- org_suspended is read with the membership so the RBAC check needs no second query.
SELECT om.role, om.deactivated_at, (o.suspended_at IS NOT NULL)::boolean AS org_suspended
FROM org_members om
JOIN organizations o ON o.id = om.org_id
WHERE om.org_id = $1 AND om.user_id = $2
LIMIT 1;

-- name: ListOrgMembers :many
SELECT om.*, u.email, u.display_name FROM org_members om
JOIN users u ON u.id = om.user_id
WHERE om.org_id = $1
ORDER BY om.created_at;

-- name: UpdateOrgMemberRole :exec
UPDATE org_members SET role = $3, updated_at = now()
WHERE org_id = $1 AND user_id = $2;

-- name: GetOrgMemberCreatedAt :one
-- created_at identifies the membership: a rejoin inserts a new row.
SELECT created_at FROM org_members WHERE org_id = $1 AND user_id = $2;

-- name: DeleteOrgMember :execrows
-- Deletes the membership identified by created_at, and no later one.
DELETE FROM org_members WHERE org_id = $1 AND user_id = $2 AND created_at = $3;

-- name: ListUserOrgs :many
-- The user's active memberships: deleted orgs and deactivated memberships are left out,
-- since every org route refuses them. A suspended org is listed, with org_suspended
-- set, so the caller can show why its routes refuse requests.
SELECT om.org_id, om.role, o.name, (o.suspended_at IS NOT NULL)::boolean AS org_suspended FROM org_members om
JOIN organizations o ON o.id = om.org_id
WHERE om.user_id = $1 AND o.deleted_at IS NULL AND om.deactivated_at IS NULL
ORDER BY o.name;

-- name: GetOrgOwnerCount :one
SELECT COUNT(*) FROM org_members WHERE org_id = $1 AND role = 'owner';

-- name: CreateOrgInvitation :one
INSERT INTO org_invitations (org_id, email, role, token, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: GetOrgInvitationByID :one
SELECT * FROM org_invitations WHERE id = $1 AND org_id = $2 LIMIT 1;

-- name: GetInvitationByToken :one
SELECT * FROM org_invitations WHERE token = $1 LIMIT 1;

-- name: LockOrgInvitation :one
-- Locks the invitation until it is accepted. FOR UPDATE waits for a cancellation
-- (DELETE) or another acceptance in progress, and makes later ones wait. No row
-- means the invitation was cancelled.
SELECT expires_at, accepted_at FROM org_invitations
WHERE id = $1 AND org_id = $2
FOR UPDATE;

-- name: AcceptInvitation :exec
UPDATE org_invitations SET accepted_at = COALESCE(accepted_at, now()) WHERE id = $1;

-- name: GetOrgSuspendedForShare :one
-- FOR SHARE conflicts with the suspend UPDATE, so a suspend cannot commit between this
-- read and the end of the caller's transaction.
SELECT (suspended_at IS NOT NULL)::boolean AS org_suspended
FROM organizations WHERE id = $1
FOR SHARE;

-- name: GetOrgSuspended :one
-- Takes no lock: the org can be suspended or unsuspended right after this read. What
-- depends on the answer checks it again with GetOrgSuspendedForShare.
SELECT (suspended_at IS NOT NULL)::boolean AS org_suspended
FROM organizations WHERE id = $1;

-- name: ListOrgInvitations :many
SELECT * FROM org_invitations
WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > now()
ORDER BY created_at DESC;

-- name: DeleteOrgInvitation :execresult
DELETE FROM org_invitations WHERE id = $1 AND org_id = $2;

-- name: GetPendingInvitationByEmail :one
SELECT id FROM org_invitations
WHERE org_id = $1 AND lower(email) = lower(@email) AND accepted_at IS NULL AND expires_at > now()
LIMIT 1;

-- name: GetOrgTier :one
SELECT tier, tier_overrides FROM organizations WHERE id = $1;

-- name: UpdateOrgTier :exec
UPDATE organizations SET tier = $2 WHERE id = $1;

-- name: UpdateOrgMFASettings :one
UPDATE organizations SET
    mfa_required_all = $2,
    mfa_remember_device_allowed = $3,
    mfa_remember_device_days = $4
WHERE id = $1 AND deleted_at IS NULL
RETURNING *;

-- name: CountAlertRulesByOrg :one
SELECT COUNT(*) FROM alert_rules WHERE org_id = $1 AND deleted_at IS NULL;

-- name: CountWatchlistsByOrg :one
SELECT COUNT(*) FROM watchlists WHERE org_id = $1 AND deleted_at IS NULL;

-- name: CountMembersByOrg :one
SELECT COUNT(*) FROM org_members WHERE org_id = $1;

-- name: CountMemberSlotsUsedByOrg :one
SELECT CAST(
    (SELECT COUNT(*) FROM org_members m WHERE m.org_id = $1)
  + (SELECT COUNT(*) FROM org_invitations i WHERE i.org_id = $1 AND i.accepted_at IS NULL AND i.expires_at > now())
AS bigint);

-- name: ListAllOrgs :many
SELECT id, tier, tier_overrides FROM organizations
WHERE deleted_at IS NULL;

-- name: DeactivateOrgMember :exec
UPDATE org_members SET deactivated_at = now(), updated_at = now()
WHERE org_id = $1 AND user_id = $2;

-- name: ReactivateOrgMember :exec
UPDATE org_members SET deactivated_at = NULL, updated_at = now()
WHERE org_id = $1 AND user_id = $2;

-- name: GetOrgMemberFull :one
SELECT om.org_id, om.user_id, om.role, om.created_at, om.updated_at,
       om.deactivated_at, om.scim_exempt,
       u.email, u.display_name
FROM org_members om
JOIN users u ON u.id = om.user_id
WHERE om.org_id = $1 AND om.user_id = $2;

-- name: CountActiveOrgMembers :one
SELECT COUNT(*)::int FROM org_members
WHERE org_id = $1 AND deactivated_at IS NULL;

-- name: CountActiveOrgOwners :one
SELECT COUNT(*)::int FROM org_members
WHERE org_id = $1 AND role = 'owner' AND deactivated_at IS NULL;

-- name: UpdateOrgMemberSCIMExempt :exec
UPDATE org_members SET scim_exempt = $3, updated_at = now()
WHERE org_id = $1 AND user_id = $2;
