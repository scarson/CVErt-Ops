-- ABOUTME: sqlc queries for SSO connection and email domain management.
-- ABOUTME: SSO connections are org-scoped (UNIQUE on org_id), a domain is verified for one of them.

-- name: CreateSSOConnection :one
INSERT INTO sso_connections (org_id, display_name, issuer_url, client_id, client_secret_enc, scopes, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *;

-- name: GetSSOConnection :one
SELECT * FROM sso_connections WHERE org_id = $1;

-- name: GetSSOConnectionForUpdate :one
-- Locks the connection for an edit computed from the values read. Unlike FOR UPDATE, this
-- lock does not block the foreign-key checks of the tables that refer to the connection.
SELECT * FROM sso_connections WHERE org_id = $1 FOR NO KEY UPDATE;

-- name: UpdateSSOConnection :one
UPDATE sso_connections SET display_name = $2, issuer_url = $3, client_id = $4,
    client_secret_enc = $5, scopes = $6, enabled = $7, updated_at = now()
WHERE org_id = $1
RETURNING *;

-- name: DeleteSSOConnection :one
DELETE FROM sso_connections WHERE org_id = $1 RETURNING id;

-- name: AddSSOEmailDomain :exec
-- A domain the connection has already keeps its token and its verification.
INSERT INTO sso_email_domains (domain, sso_connection_id, org_id)
VALUES ($1, $2, $3)
ON CONFLICT (domain, sso_connection_id) DO NOTHING;

-- name: DeleteSSOEmailDomainsExcept :exec
DELETE FROM sso_email_domains WHERE sso_connection_id = @sso_connection_id AND domain <> ALL(@kept::text[]);

-- name: ListSSOEmailDomains :many
SELECT domain, verification_token, verified_at
FROM sso_email_domains WHERE sso_connection_id = $1 ORDER BY domain;

-- name: MarkSSOEmailDomainVerified :execrows
-- The token shows that the domain was not removed and added again since it was looked up.
UPDATE sso_email_domains SET verified_at = COALESCE(verified_at, now())
WHERE sso_connection_id = @sso_connection_id AND domain = @domain AND verification_token = @verification_token;

-- name: LookupSSOByDomain :one
-- With include_unverified, several connections can have the domain: the verified one comes first.
SELECT sc.id, sc.org_id, sc.display_name, sc.issuer_url, sc.client_id, sc.scopes, sc.enabled
FROM sso_email_domains sed
JOIN sso_connections sc ON sed.sso_connection_id = sc.id
WHERE sed.domain = @domain AND sc.enabled = true
  AND (sed.verified_at IS NOT NULL OR @include_unverified::boolean)
ORDER BY sed.verified_at IS NULL, sc.created_at, sc.id
LIMIT 1;

-- name: GetSSOConnectionByID :one
SELECT * FROM sso_connections WHERE id = $1;

-- name: LockSSOConnectionForIssuer :one
-- Locks the connection while an identity its issuer vouched for is linked, if issuer_url is
-- still its issuer. FOR SHARE lets several users link side by side, and makes a change of
-- the connection (FOR NO KEY UPDATE) wait for them and them for it.
SELECT id FROM sso_connections WHERE id = @id AND issuer_url = @issuer_url FOR SHARE;

-- name: LockSSOConnectionOfOrg :one
-- Locks the org's connection while links made through it are removed, so that a change or a
-- delete of the connection, which removes links too, waits.
SELECT id FROM sso_connections WHERE org_id = $1 FOR SHARE;

-- name: LockSSOLinkMembership :one
-- Locks the user's active membership in the connection's org while an identity is linked, if the
-- org is not deleted. FOR KEY SHARE makes a removal of the membership wait, and nothing else.
SELECT m.user_id FROM org_members m
JOIN sso_connections c ON c.org_id = m.org_id
JOIN organizations o ON o.id = m.org_id
WHERE c.id = @connection_id AND m.user_id = @user_id
  AND m.deactivated_at IS NULL AND o.deleted_at IS NULL
FOR KEY SHARE OF m;

-- name: GetUserBySSOIdentity :one
-- Returns the user linked to a subject of issuer_url, if that is still the issuer of the
-- connection and the user is an active member of the connection's org, which is not deleted.
-- One statement reads the connection and the link, so the link it returns was made under
-- that issuer.
SELECT u.* FROM users u
JOIN user_identities ui ON ui.user_id = u.id
JOIN sso_connections c ON c.id = @connection_id AND c.issuer_url = @issuer_url
JOIN org_members m ON m.org_id = c.org_id AND m.user_id = u.id AND m.deactivated_at IS NULL
JOIN organizations o ON o.id = c.org_id AND o.deleted_at IS NULL
WHERE ui.provider = @provider AND ui.provider_user_id = @subject
LIMIT 1;
