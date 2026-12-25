# Email deliveries that treat each recipient on its own

> **Date:** 2026-12-25
> **Commits:** on `claude/email-delivery`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Sending | `internal/notify/email.go` | `EmailSendToEach` sends one message to every recipient the mail server takes it for and says what became of each. `EmailSend` is the same with one error, for senders of mail to one person |
| Progress | migration 000081, `notification_deliveries.sql`, `RecordEmailRecipients` | The recipients that were accepted and refused, written under the worker's claim. A retry goes to the others |
| Status | `ExhaustDelivery`, `recordFailure` | `succeeded` with a `last_error` when somebody has the message, `failed` when nobody has |
| Channel test | `internal/api/channels.go` | A note names the recipients that the message did not reach |
| Content | `internal/notify/template.go`, `render.go`, `internal/textclean` | Alert and resolution emails list at most 25 CVEs, as digests do. Text from the feeds and names are on one line without control, format or bidirectional characters |
| No mail server | `internal/config`, `internal/doctor` | `SMTP_HOST` has no default. Unset or empty means that there is no mail server |
| Invitations | `internal/api/orgs.go`, `InviteMemberDialog.vue`, `MembersView.vue` | The answers to a create and a resend hold `email_error` when no email went out. The members page shows it and what to do, and has a button that sends the email again |
| Test server | `internal/testutil/scriptedsmtp.go` | `ScriptedSMTP` refuses, defers, hangs up or stays silent as a test says |

## Key implementation decisions

- **One message for all recipients, not one each.** SMTP answers for each recipient (`RCPT`) and then once for the text, so one transaction is enough to leave a refused recipient out. It needs one record of progress instead of 50, takes one round trip per recipient instead of a whole message, and counts as one message where a provider limits messages per minute or per connection. The price: a refusal of the text itself cannot be laid to one recipient, so it holds for all of them.
- **go-mail's `smtp.Client`, not its `Client.Send`.** `Send` resets the transaction when one recipient is refused, and reports errors that come after the acceptance. The message, its headers and the sign-in still come from go-mail.
- **Everything is rendered before the connection opens,** so nothing but the connection can fail between `DATA` and its end. On a connection error the connection is closed without a `QUIT`.
- **552 waits like 452.** RFC 5321 section 4.5.3.1.10 tells clients to read it so, because older servers answer it when a message has too many recipients. A 421 needs no case of its own: the next command fails if the server hangs up.
- **The status is decided in SQL** from the stored recipients, not from what the worker remembers. Only a `failed` delivery can be sent again by hand, so a delivery that reached somebody is never sent twice that way.
- **Addresses are compared without letter case,** as the check of a channel's recipients does, and without the display name.
- **The invitation's link stays in the email only.** Accepting an invitation verifies the account's address, which holds because nobody but the reader of that mailbox has the link. So an admin whose invitation email did not go out is told to have the cause fixed and to send it again, not given the link.
- **The stuck threshold's minimum is 75 seconds,** the sum of an email's time limits. The default stays at 2 minutes. The claim is renewed right before the send, and the time for sending runs from before the renewal.

## Gotchas discovered

- A caller's context does not bound the exchange after go-mail has dialed. `allow` puts its deadline on each step, and `connect` closes the connection when the time for connecting and signing in is over. go-mail's timeout applies to each step of that, so it could take three times as long as set.
- go-mail's `WithTLSPortPolicy` replaces port 25 with 587. `WithTLSPolicy` keeps the configured port.
- The time for asking about recipients runs from the start of the envelope. Were it to run from the first `RCPT`, a server that is slow to answer about the sender and the recipients would use up the whole envelope at every attempt, and nobody would get the message.
- A server that has the whole text and does not answer may have taken the message. It is sent again: arriving twice is better than being lost.
- Zero-width joiners belong to words in Persian and Malayalam and to emoji such as a family, so `textclean` keeps them after a visible character. Every other format character becomes a space.
- A word longer than an HTML email is wide stretches the whole message, so the templates let words break.
- The time limit for asking about recipients is separate from the one for the envelope. Without it, a server that takes a second per answer would never get a message to a long list.
- When the channel cannot be read at the last try, its recipients are not known. The text then says how many have the message.
- Mailpit refuses recipients with `--smtp-allowed-recipients`, which makes a check by hand easy.
- huma leaves the fields of an embedded struct out of the schema unless the embedded type is exported, so `mailedInvitation` embeds `InvitationEntry`, as `channelCreateEntry` does `ChannelEntry`.

## Quality checks

- **go vet, golangci-lint** on the changed packages: clean
- **Tests:** `internal/notify` in full; the delivery, channel and SMTP tests of `internal/store` and `internal/api` by name; the migration's test; the generated API files' guards; the web unit tests. The whole suites ran in CI
- **49 deliberate changes** to the code each fail a test
- **By hand:** a message to three recipients through Mailpit 1.35.1, one of them refused: the other two got it once, and none is named in `To`
- **Review, 27 more deliberate changes:** each fails a test, except one that makes no difference (a `QUIT` on a connection that already failed)
- **By hand against Postfix 3.11.8:** refused and deferred recipients, STARTTLS offered, demanded and missing, an untrusted certificate, a recipient limit, a size limit and 50 recipients
- **In a browser:** the delivery log, the channel test, the members page and the admin deliveries page at 375 and 1280 pixels
