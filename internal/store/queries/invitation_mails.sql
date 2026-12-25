-- ABOUTME: sqlc queries for the hourly limits on invitation mails (invitation_mail.go).
-- ABOUTME: invitation_mails.email holds the trimmed address in lower case.

-- name: LockInvitationMailAddress :exec
-- Takes the address's lock until the transaction ends, whatever org the transaction is for.
-- The count that follows is a statement of its own, so it sees what the previous holder
-- stored. The first key is "MAIL" in ASCII.
SELECT pg_advisory_xact_lock(1296124236, hashtext(lower(sqlc.arg(email)::text)));

-- name: ListInvitationMailTimesByAddress :many
-- Counts the mails of every org, so it runs without the org filter (readAcrossOrgs). It
-- returns times and nothing else, so no caller can learn which org sent a mail.
SELECT created_at FROM invitation_mails
WHERE email = lower(sqlc.arg(email)::text) AND created_at > sqlc.arg(since)
ORDER BY created_at DESC;

-- name: ListInvitationMailTimesByOrg :many
SELECT created_at FROM invitation_mails
WHERE org_id = sqlc.arg(org_id) AND created_at > sqlc.arg(since)
ORDER BY created_at DESC;

-- name: CreateInvitationMail :exec
INSERT INTO invitation_mails (org_id, email) VALUES (sqlc.arg(org_id), lower(sqlc.arg(email)::text));
