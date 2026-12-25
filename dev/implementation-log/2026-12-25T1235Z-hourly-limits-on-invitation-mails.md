# Hourly limits on invitation mails

> **Date:** 2026-12-25
> **Commits:** on `claude/invitation-mail-limit`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Record of mails | migration 000078, `internal/store/queries/invitation_mails.sql` | `invitation_mails` holds a row for each invitation mail: org, address in lower case without spaces around it, time. Row-level security applies. Retention deletes a row after a day |
| Limits | `internal/store/invitation_mail.go`, `org.go` | `InviteToOrg` and `ResendOrgInvitation` take the limits, count the mails of the last hour and store the next one in one transaction. Over a limit nothing is stored |
| Answers | `internal/api/orgs.go` | 429 with `Retry-After` and one text for both limits. An invitation takes one bare address of at most 254 characters, as the account endpoints do, and none at an IP address in brackets |
| Names in the mail | `internal/notify/render.go` | The org's and the inviter's name are one line of at most 100 characters each, without control characters, and no mail program makes a link of them |
| Settings | `internal/config`, `.env.example`, `docker/compose.prod.yml` | `INVITATION_MAX_PER_ADDRESS_PER_HOUR` = 3, `INVITATION_MAX_PER_ORG_PER_HOUR` = 50 |

## Key implementation decisions

- **Lock order:** the org's member-slot lock (`LockTierLimit`), then the lock on the address (`LockInvitationMailAddress`), then nothing that waits for either. Creating an invitation takes the first one anyway, as the first lock of its transaction, and it is enough to put the org's mails in a row, so there is no third lock. Resending takes it too. The lock on the address comes last because it is the one that orgs share.
- **The transaction stays the org's.** The count for an address covers every org, so `readAcrossOrgs` lifts the org filter for that one query and puts it back, also if the query fails. The setting is local to the transaction, so no other user of the connection sees it. With `withBypassTx` for the whole transaction, the invitation's own statements would lose their second layer of isolation. The query returns times, not rows.
- **Spellings of a domain** count as one address: `invitationMailAddress` counts by the ASCII form (`golang.org/x/net/idna`, a module the build held already and which `go.mod` lists as a direct dependency). The mail goes to the address as it was typed.
- **One answer for both limits.** It names neither the limit nor an org. With both reached, `Retry-After` is the longer wait.
- **A mail counts when it is allowed, not when it is delivered.** A mail server can take a mail and the connection fail after it. With no mail server configured nothing is sent and nothing counts. Both decisions and the sending use one reading of the SMTP settings, which a reload can change.
- **The order of refusals** on a create is the member limit (403), a pending invitation (409), the mail limits (429).
- **A refused request writes no audit entry,** as for the other limits.
- **The names are changed in the mail only.** Stored names, the app and other mails show them as they are. A space goes after a full stop that a letter or digit follows, and before the slash of `:/`. The cut to 100 characters comes after that and takes a letter together with its accents.

## Gotchas discovered

- `idna.Lookup` refuses names that DNS serves (`ab--cd.com`, `my_host.example`) and returns their folded form with the error. The count uses the form and ignores the error, so such an address can be invited and its spellings still count together.
- `lower()` runs in SQL for the stored address, the lookup and the lock key, so the three agree whatever the database's collation does with a letter.
- The web client rewrites every 429 with a `Retry-After` into the server's reason and the wait in words, so the invite dialog needed a test and no code.

## Quality checks

- **go build ./..., go vet, golangci-lint** on the changed packages: clean
- **Tests:** the tests of invitations, their limits and the read across orgs in `internal/store` and `internal/api` by name, the rendering tests of `internal/notify`, and the whole suites in CI. In two rounds, 25 and 19 deliberate changes to the code each fail a test
- **Load:** 24 workers that invited, resent, cancelled, accepted, removed, provisioned and suspended over 4 orgs met no deadlock, and each org ended at exactly its limit
- **With 400,000 rows,** an invitation took 18 ms, a refusal for an address with 2,000 mails 5 ms and a retention batch of 10,000 rows 39 ms. The plans for the app's database role use the three indexes
- **In a browser,** the invite dialog shows the refusal with its wait and keeps the address
