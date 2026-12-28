# A To header on every email

> **Date:** 2026-12-22
> **Commits:** `9619e4a8` on `claude/email-to-header`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md` (PR 1)

## What was built

| Feature | Files | Description |
|---|---|---|
| Recipient headers (PLAN.md §11.4) | `internal/notify/email.go` | A single recipient is in `To`. Several are in Bcc, under `To: undisclosed-recipients:;` |

## Key implementation decisions

- **One message for several recipients, not one each**: a delivery has one status for its channel, so a failure halfway would make the retry send again to those already served.
- **No header is excluded from the disclosure check**: the Inbucket sink adds no header that names a mailbox, so the test checks every header and both bodies for all three addresses.

## Gotchas discovered

- **go-mail v0.7.3 has no address-header form for an empty group**, so `To` is written with `SetGenHeader`. The recipients of the SMTP transaction still come from Bcc alone, and go-mail writes no `Bcc` header.
- **A recipient's name is in the message's headers** when there is one recipient. An RFC 2047 encoded word in the name can decode to CR and LF; go-mail encodes the name again, so no header can be added. `TestEmailSend_RecipientNameHeaderInjection` pins it, and fails when the decoded name is written as it is.

## Quality checks

- **go build ./..., go vet and golangci-lint (`internal/notify`):** clean
- **Tests:** the eight `TestEmailSend_` tests pass against an Inbucket SMTP server. The three that check the headers failed before the change because `To` was missing. The full suites run in CI on the pull request.
