-- ABOUTME: sqlc queries for the accounts, identities and memberships a SCIM user request changes.
-- ABOUTME: Accounts and identities are global; memberships are org-scoped (RLS).

-- name: GetAccountBySCIMIdentity :one
-- Finds the account linked to an externalId, and reports whether its email is
-- user_name in any letter case.
SELECT u.id, (lower(u.email) = lower(@user_name))::boolean AS user_name_matches
FROM user_identities i
JOIN users u ON u.id = i.user_id
WHERE i.provider = @provider AND i.provider_user_id = @external_id;

-- name: FindAccountForSCIMUserName :one
-- Finds the account whose email is user_name in any letter case.
SELECT id FROM users WHERE lower(email) = lower(@user_name);

-- name: LockMembershipForSCIMUser :one
-- Locks the membership a SCIM user request changes until the transaction ends, so
-- requests for one member run one after the other.
SELECT role, scim_exempt, deactivated_at FROM org_members
WHERE org_id = @org_id AND user_id = @user_id
FOR NO KEY UPDATE;

-- name: LockSCIMDeactivation :exec
-- Locks the memberships that decide a deactivation: the member's own and those of
-- the org's active owners. A deactivation or removal of an owner in progress is
-- waited for, and the next statement counts the owners it leaves. The user ID order
-- is that of every transaction that locks several memberships (scim_roles.go).
SELECT 1 FROM org_members
WHERE org_id = @org_id
  AND (user_id = @user_id OR (role = 'owner' AND deactivated_at IS NULL))
ORDER BY user_id
FOR NO KEY UPDATE;

-- name: LockAccountForSCIMUser :one
-- Locks the account row before its email or display name is changed. FOR UPDATE
-- conflicts with the FOR KEY SHARE that the foreign keys of org_members and
-- user_identities take on it, so no other org can be joined and no identity
-- linked until the transaction ends, and with an UPDATE that sets a password or
-- disables the account. A join, link, password change or disable in progress is
-- waited for, and the next statement sees it.
SELECT email, display_name, (lower(email) = lower(@user_name))::boolean AS user_name_matches
FROM users WHERE id = @id
FOR UPDATE;

-- name: IsAccountManagedBySCIM :one
-- Whether the account belongs wholly to one org's SCIM configuration: it has no
-- password, no identity of another provider, no membership of another org (active,
-- deactivated, or of a deleted org), is not a site admin and has not been disabled
-- by one. Needs RLS bypass:
-- under an org's own context the other memberships are invisible.
SELECT (
    u.password_hash IS NULL
    AND NOT u.is_site_admin
    AND u.disabled_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id AND i.provider <> @provider)
    AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.user_id = u.id AND m.org_id <> @org_id)
)::boolean AS managed
FROM users u WHERE u.id = @id;

-- name: IsUserNameTakenByOther :one
-- Whether another account has the email user_name, in any letter case.
SELECT EXISTS (
    SELECT 1 FROM users WHERE lower(email) = lower(@user_name) AND id <> @id
)::boolean AS taken;

-- name: LinkSCIMIdentity :one
-- Links the externalId to the user. Returns no row, and changes nothing, if the
-- externalId is linked to another user.
INSERT INTO user_identities (user_id, provider, provider_user_id, email)
VALUES (@user_id, @provider, @external_id, @email)
ON CONFLICT (provider, provider_user_id)
DO UPDATE SET email = EXCLUDED.email WHERE user_identities.user_id = EXCLUDED.user_id
RETURNING id;

-- name: UnlinkOtherSCIMIdentities :exec
-- Removes the user's links to every other externalId of the provider.
DELETE FROM user_identities
WHERE user_id = @user_id AND provider = @provider AND provider_user_id <> @external_id;
