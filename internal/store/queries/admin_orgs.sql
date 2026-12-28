-- ABOUTME: sqlc queries for site admin organization management.
-- ABOUTME: All queries run via withBypassTx (admin is not a member of target orgs).

-- name: AdminGetOrgByID :one
SELECT * FROM organizations WHERE id = $1;

-- name: AdminCountOrgAlertRules :one
SELECT COUNT(*) FROM alert_rules WHERE org_id = $1 AND deleted_at IS NULL;

-- name: AdminCountOrgWatchlists :one
SELECT COUNT(*) FROM watchlists WHERE org_id = $1 AND deleted_at IS NULL;

-- name: AdminCountOrgMembers :one
SELECT COUNT(*) FROM org_members WHERE org_id = $1;

-- name: AdminCountOrgChannels :one
SELECT COUNT(*) FROM notification_channels WHERE org_id = $1 AND deleted_at IS NULL;
